// An emailed link carries its token after the #, which is never sent to a
// server. Put it in the form and take it out of the address bar.
(function () {
  var input = document.querySelector("input[data-link-token]");
  if (!input) return;
  var token = new URLSearchParams(location.hash.slice(1)).get("token");
  if (token) {
    input.value = token;
    history.replaceState(null, "", location.pathname);
  } else if (!input.value) {
    var missing = document.querySelector("[data-link-missing]");
    if (missing) missing.hidden = false;
  }
})();
