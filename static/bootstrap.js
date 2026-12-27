(function() {
  var P = __UBLPROXY_PORTAL__;
  var H = __UBLPROXY_HOST__;
  var loaded = false;

  document.addEventListener("keydown", function(e) {
    // Alt+Shift+B to toggle the element picker
    if (!e.altKey || !e.shiftKey || e.code !== "KeyB") return;
    e.preventDefault();
    e.stopPropagation();

    if (loaded) {
      // Toggle visibility if already loaded
      var existing = document.getElementById("__ublproxy_picker__");
      if (existing) {
        if (existing.style.display === "none") {
          existing.style.display = "";
          if (existing.__ublproxyOpen) existing.__ublproxyOpen();
        } else {
          existing.style.display = "none";
        }
      }
      return;
    }

    loaded = true;

    // Fetch the picker script from the portal and inject it
    fetch(P + "/api/picker.js", {
      credentials: "omit"
    })
    .then(function(r) {
      if (!r.ok) throw new Error("Failed to load picker: " + r.status);
      return r.text();
    })
    .then(function(code) {
      // Execute the picker code with portal URL and host in scope
      var fn = new Function("UBLPROXY_PORTAL", "UBLPROXY_HOST", code);
      fn(P, H);
    })
    .catch(function(err) {
      console.error("[ublproxy]", err);
      loaded = false;
    });
  });
})();
