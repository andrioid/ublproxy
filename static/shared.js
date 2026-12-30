/* ublproxy shared JavaScript */
(function() {
  'use strict';

  var TOKEN_KEY = 'ublproxy_token';

  // --- Token management ---
  function getToken() { return localStorage.getItem(TOKEN_KEY); }
  function setToken(t) { localStorage.setItem(TOKEN_KEY, t); }
  function clearToken() { localStorage.removeItem(TOKEN_KEY); }

  function authHeaders() {
    return { 'Authorization': 'Bearer ' + getToken(), 'Content-Type': 'application/json' };
  }

  // --- Base64url helpers (for WebAuthn) ---
  function b64urlToBytes(b64url) {
    var b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
    var pad = b64.length % 4;
    if (pad) b64 += '===='.slice(pad);
    var binary = atob(b64);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
  }

  function bytesToB64url(buffer) {
    var bytes = new Uint8Array(buffer);
    var binary = '';
    for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  // --- DOM helpers ---
  function show(el) { el.classList.remove('hidden'); }
  function hide(el) { el.classList.add('hidden'); }

  function showMsg(el, text, type) {
    el.textContent = text;
    el.className = 'msg ' + type;
  }

  function clearMsg(el) {
    el.textContent = '';
    el.className = 'msg';
  }

  function setTechnicalText(el, text) {
    el.textContent = '';
    var parts = text.split(/([./^$,_-])/);
    parts.forEach(function(part, index) {
      if (!part) return;
      el.appendChild(document.createTextNode(part));
      if (index % 2 === 1 && index < parts.length - 1) el.appendChild(document.createElement('wbr'));
    });
  }

  // --- Navigation ---
  function initNav() {
    var currentPath = location.pathname;
    var current = document.getElementById('nav-current');
    if (current) current.textContent = ({'/':'Dashboard','/rules':'Rules','/subscriptions':'Subscriptions','/activity':'Activity','/network':'Network','/users':'Users'})[currentPath] || 'Portal';
    var menu = document.getElementById('nav-menu');
    function closeMenu(restoreFocus) {
      if (!menu) return;
      menu.setAttribute('aria-expanded', 'false');
      if (restoreFocus) menu.focus();
    }
    if (menu) menu.addEventListener('click', function() {
      menu.setAttribute('aria-expanded', menu.getAttribute('aria-expanded') === 'true' ? 'false' : 'true');
    });
    if (document.addEventListener) document.addEventListener('keydown', function(event) {
      if (event.key === 'Escape' && menu && menu.getAttribute('aria-expanded') === 'true') {
        closeMenu(true);
      }
    });
    var links = document.querySelectorAll('.nav-link');
    links.forEach(function(link) {
      if (link.getAttribute('href') === currentPath) {
        link.classList.add('active');
        link.setAttribute('aria-current', 'page');
      }
    });
  }

  // --- Auth state ---
  var _isAdmin = false;
  var _currentUser = '';

  function isAdmin() { return _isAdmin; }

  // Each page calls ublproxy.checkSession(onAuth, onUnauth)
  // onAuth() is called when user is authenticated
  // onUnauth() is called when user is not authenticated
  async function checkSession(onAuth, onUnauth) {
    var token = getToken();
    var sessionError = document.getElementById('session-error');
    if (sessionError) hide(sessionError);
    ['auth-view', 'unauth-view', 'forbidden-view'].forEach(function(id) {
      var view = document.getElementById(id);
      if (view) hide(view);
    });
    var navStatus = document.getElementById('nav-status');
    var navLogout = document.getElementById('nav-logout');
    var authLinks = document.querySelectorAll('[data-auth]');
    var adminLinks = document.querySelectorAll('[data-admin]');

    function hideAll() {
      if (navStatus) navStatus.textContent = 'Not signed in';
      if (navLogout) hide(navLogout);
      authLinks.forEach(function(l) { hide(l); });
      adminLinks.forEach(function(l) { hide(l); });
      _isAdmin = false;
      _currentUser = '';
    }

    if (!token) {
      hideAll();
      if (onUnauth) onUnauth();
      return;
    }

    try {
      var resp = await fetch('/api/whoami', { headers: { 'Authorization': 'Bearer ' + token } });
      if (resp.ok) {
        var data = await resp.json();
        _isAdmin = data.is_admin || false;
        _currentUser = data.credential_id || '';
        if (navStatus) navStatus.innerHTML = '<span class="ok">Signed in</span>';
        if (navLogout) show(navLogout);
        authLinks.forEach(function(l) { show(l); });
        adminLinks.forEach(function(l) { if (_isAdmin) show(l); else hide(l); });
        if (onAuth) onAuth();
        return;
      }
      if (resp.status !== 401) throw new Error('Session check unavailable');
    } catch (_) {
      hideAll();
      if (navStatus) navStatus.textContent = 'Session unavailable';
      if (sessionError) show(sessionError);
      var retry = document.getElementById('session-retry');
      if (retry) retry.onclick = function() { checkSession(onAuth, onUnauth); };
      return;
    }

    clearToken();
    hideAll();
    if (onUnauth) onUnauth();
  }

  // --- WebAuthn Register ---
  async function register(msgEl, onSuccess) {
    clearMsg(msgEl);
    if (!window.PublicKeyCredential) {
      showMsg(msgEl, 'WebAuthn is not supported in this browser. Use a modern browser over HTTPS.', 'error');
      return;
    }
    showMsg(msgEl, 'Starting registration\u2026', 'info');
    try {
      var beginResp = await fetch('/api/auth/register/begin', { method: 'POST' });
      if (!beginResp.ok) { var e = await beginResp.json(); throw new Error(e.error || 'Failed to start registration'); }
      var opts = await beginResp.json();
      var publicKey = {
        challenge: b64urlToBytes(opts.challenge),
        rp: opts.rp,
        user: { id: b64urlToBytes(opts.user.id), name: opts.user.name, displayName: opts.user.displayName },
        pubKeyCredParams: opts.pubKeyCredParams,
        attestation: opts.attestation,
        authenticatorSelection: opts.authenticatorSelection
      };
      showMsg(msgEl, 'Waiting for passkey\u2026', 'info');
      var credential = await navigator.credentials.create({ publicKey: publicKey });
      var finishBody = {
        attestationObject: bytesToB64url(credential.response.attestationObject),
        clientDataJSON: bytesToB64url(credential.response.clientDataJSON)
      };
      var finishResp = await fetch('/api/auth/register/finish', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(finishBody)
      });
      if (!finishResp.ok) { var e2 = await finishResp.json(); throw new Error(e2.error || 'Registration failed'); }
      var result = await finishResp.json();
      setToken(result.token);
      showMsg(msgEl, 'Passkey registered successfully!', 'success');
      if (onSuccess) onSuccess();
    } catch (err) {
      showMsg(msgEl, err.name === 'NotAllowedError' ? 'Registration was cancelled.' : 'Registration failed: ' + err.message, 'error');
    }
  }

  // --- WebAuthn Login ---
  async function login(msgEl, onSuccess) {
    clearMsg(msgEl);
    if (!window.PublicKeyCredential) {
      showMsg(msgEl, 'WebAuthn is not supported in this browser. Use a modern browser over HTTPS.', 'error');
      return;
    }
    showMsg(msgEl, 'Starting login\u2026', 'info');
    try {
      var beginResp = await fetch('/api/auth/login/begin', { method: 'POST' });
      if (!beginResp.ok) { var e = await beginResp.json(); throw new Error(e.error || 'Failed to start login'); }
      var opts = await beginResp.json();
      var publicKey = { challenge: b64urlToBytes(opts.challenge), rpId: opts.rpId, userVerification: opts.userVerification };
      if (opts.allowCredentials && opts.allowCredentials.length > 0) {
        publicKey.allowCredentials = opts.allowCredentials.map(function(c) { return { type: c.type, id: b64urlToBytes(c.id) }; });
      }
      showMsg(msgEl, 'Waiting for passkey\u2026', 'info');
      var assertion = await navigator.credentials.get({ publicKey: publicKey });
      var finishBody = {
        credentialId: bytesToB64url(assertion.rawId),
        authenticatorData: bytesToB64url(assertion.response.authenticatorData),
        clientDataJSON: bytesToB64url(assertion.response.clientDataJSON),
        signature: bytesToB64url(assertion.response.signature)
      };
      var finishResp = await fetch('/api/auth/login/finish', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(finishBody)
      });
      if (!finishResp.ok) { var e2 = await finishResp.json(); throw new Error(e2.error || 'Login failed'); }
      var result = await finishResp.json();
      setToken(result.token);
      showMsg(msgEl, 'Login successful!', 'success');
      if (onSuccess) onSuccess();
    } catch (err) {
      showMsg(msgEl, err.name === 'NotAllowedError' ? 'Login was cancelled.' : 'Login failed: ' + err.message, 'error');
    }
  }

  // --- Auth gating ---
  // Checks session and toggles #auth-view / #unauth-view / #forbidden-view.
  // opts.requireAdmin: if true, shows #forbidden-view for non-admin users.
  // opts.onUnauth: optional callback when user is not authenticated (e.g. clear intervals).
  function authGate(onReady, opts) {
    opts = opts || {};
    checkSession(
      function onAuth() {
        if (opts.requireAdmin && !_isAdmin) {
          hide(document.getElementById('auth-view'));
          hide(document.getElementById('unauth-view'));
          show(document.getElementById('forbidden-view'));
          return;
        }
        show(document.getElementById('auth-view'));
        hide(document.getElementById('unauth-view'));
        var forbidden = document.getElementById('forbidden-view');
        if (forbidden) hide(forbidden);
        if (onReady) onReady();
      },
      function onUnauth() {
        hide(document.getElementById('auth-view'));
        var forbidden = document.getElementById('forbidden-view');
        if (forbidden) hide(forbidden);
        show(document.getElementById('unauth-view'));
        if (opts.onUnauth) opts.onUnauth();
      }
    );
  }

  // --- API helpers ---
  async function apiPatch(path, body) {
    var resp = await fetch(path, {
      method: 'PATCH', headers: authHeaders(), body: JSON.stringify(body)
    });
    if (!resp.ok) throw new Error('Server rejected the change (HTTP ' + resp.status + ').');
  }

  function createToggle(checked, onChange, name, msgEl) {
    var toggle = document.createElement('label');
    toggle.className = 'toggle';
    toggle.innerHTML = '<input type="checkbox"' + (checked ? ' checked' : '') + '><span class="toggle-slider"></span>';
    var input = toggle.querySelector('input');
    input.setAttribute('aria-label', name);
    input.addEventListener('change', async function() {
      var requested = input.checked;
      input.disabled = true;
      showMsg(msgEl, 'Saving…', 'info');
      try {
        await onChange(requested);
        checked = requested;
        showMsg(msgEl, 'Saved. ' + name + (checked ? ' is enabled.' : ' is paused.'), 'success');
      } catch (err) {
        // A lost response may follow a committed write. Reload reconciles it.
        input.checked = checked;
        showMsg(msgEl, 'Change could not be confirmed. Last confirmed state restored. Retry or reload to check.', 'error');
      } finally {
        input.disabled = false;
      }
    });
    return toggle;
  }

  // Describe only simple syntax exactly; complex filters retain their source text.
  function ruleEffect(rule) {
    var text = rule.rule;
    var host = text.match(/^@@\|\|([a-z0-9.-]+)\^$/i);
    if (host) return host[1] + ' and subdomains: bypass filtering and HTTPS inspection on new connections.';
    if (text.indexOf('@@') === 0) return 'Network exception: may bypass HTTPS inspection where it matches. Check the exact rule.';
    var scope = rule.domain ? 'Only on ' + rule.domain + ' and subdomains.' : 'No extra site restriction.';
    if (text.indexOf('#@#') >= 0) return 'Allow matching elements to remain visible. ' + scope;
    if (text.indexOf('##') >= 0) return 'Hide matching elements or apply cosmetic filtering. ' + scope;
    return 'Block matching requests. ' + scope;
  }

  // NET-10: the server classifies the exact submitted rule, including edits
  // and enable operations. No confirmation can bypass an invalid-entry error.
  async function networkRequest(path, method, body) {
    async function send(payload) {
      var response=await fetch(path,{method:method,headers:window.ublproxy.authHeaders(),body:JSON.stringify(payload)});
      var data;try{data=await response.json();}catch(_){data={};}
      return {response:response,data:data};
    }
    var result=await send(body);
    if(result.response.status===422 && result.data.requiresBroadConfirmation && !body.confirmBroad) {
      if(!await window.ublproxy.confirmBroadRule(result.data.effect)){var cancelled=Error('Broad rule confirmation cancelled; no change saved.');cancelled.cancelled=true;throw cancelled;}
      result=await send(Object.assign({},body,{confirmBroad:true}));
    }
    if(!result.response.ok){var failure=Error(result.data.error||'HTTP '+result.response.status);failure.status=result.response.status;throw failure;}
    return result.data;
  }
  function confirmBroadRule(effect) {
    return new Promise(function(resolve){
      var dialog=document.createElement('dialog');dialog.setAttribute('aria-labelledby','broad-rule-title');
      var heading=document.createElement('h2');heading.id='broad-rule-title';heading.textContent='Confirm broad network rule';dialog.appendChild(heading);
      var description=document.createElement('p');description.textContent=effect;dialog.appendChild(description);
      var label=document.createElement('label');label.className='field';var acknowledge=document.createElement('input');acknowledge.type='checkbox';
      label.appendChild(acknowledge);label.appendChild(document.createTextNode('I understand the broader effects beyond one site.'));dialog.appendChild(label);
      var actions=document.createElement('div');actions.className='card-actions';var cancel=document.createElement('button');cancel.className='btn btn-secondary';cancel.textContent='Cancel';
      var confirm=document.createElement('button');confirm.className='btn btn-primary';confirm.textContent='Confirm broad rule';confirm.disabled=true;
      actions.appendChild(cancel);actions.appendChild(confirm);dialog.appendChild(actions);
      var previous=document.activeElement;function finish(value){dialog.close();dialog.remove();if(previous&&previous.focus)previous.focus();resolve(value);}
      acknowledge.addEventListener('change',function(){confirm.disabled=!acknowledge.checked;});
      cancel.addEventListener('click',function(){finish(false);});confirm.addEventListener('click',function(){if(acknowledge.checked)finish(true);});
      dialog.addEventListener('cancel',function(event){event.preventDefault();finish(false);});document.body.appendChild(dialog);dialog.showModal();cancel.focus();
    });
  }

  // --- Logout ---
  async function logout() {
    try {
      var token = getToken();
      if (token) { await fetch('/api/auth/logout', { method: 'POST', headers: { 'Authorization': 'Bearer ' + token } }); }
    } catch (_) {}
    clearToken();
    location.href = '/';
  }

  // --- Expose API ---
  window.ublproxy = {
    getToken: getToken,
    setToken: setToken,
    clearToken: clearToken,
    authHeaders: authHeaders,
    b64urlToBytes: b64urlToBytes,
    bytesToB64url: bytesToB64url,
    show: show,
    hide: hide,
    showMsg: showMsg,
    clearMsg: clearMsg,
    checkSession: checkSession,
    authGate: authGate,
    isAdmin: isAdmin,
    currentUser: function() { return _currentUser; },
    ruleEffect: ruleEffect,
    register: register,
    login: login,
    logout: logout,
    apiPatch: apiPatch,
    networkRequest: networkRequest,
    confirmBroadRule: confirmBroadRule,
    createToggle: createToggle,
    setTechnicalText: setTechnicalText,
    initNav: initNav
  };

  // Auto-init nav on load
  initNav();

  // Bind logout button
  var logoutBtn = document.getElementById('nav-logout');
  if (logoutBtn) {
    logoutBtn.addEventListener('click', function(e) {
      e.preventDefault();
      logout();
    });
  }
})();
