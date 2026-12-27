/* Tobira agentic-site replica — interactions
   Built with REA's understand → rebuild method. */
(function () {
  "use strict";

  // ---- Reveal on scroll ----
  var revealEls = document.querySelectorAll(
    ".section, .hero__card, .mini-card, .conv, .stat, .plan, .feature, .biz-card, .compare__col, .sec-card, .net"
  );
  revealEls.forEach(function (el) { el.classList.add("reveal"); });

  if ("IntersectionObserver" in window) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) {
          e.target.classList.add("in");
          io.unobserve(e.target);
        }
      });
    }, { threshold: 0.08 });
    revealEls.forEach(function (el) { io.observe(el); });
  } else {
    revealEls.forEach(function (el) { el.classList.add("in"); });
  }

  // ---- Animated stat counters ----
  function animateCount(el) {
    var target = parseFloat(el.getAttribute("data-count"));
    var suffix = el.getAttribute("data-suffix") || "";
    var prefix = el.textContent.trim().charAt(0) === "-" ? "-" : "";
    var start = 0;
    var dur = 1100;
    var t0 = null;
    function step(ts) {
      if (!t0) t0 = ts;
      var p = Math.min((ts - t0) / dur, 1);
      var eased = 1 - Math.pow(1 - p, 3);
      var val = Math.round(start + (target - start) * eased);
      el.textContent = prefix + val + suffix;
      if (p < 1) requestAnimationFrame(step);
      else el.textContent = prefix + target + suffix;
    }
    requestAnimationFrame(step);
  }

  var nums = document.querySelectorAll(".stat__num[data-count]");
  if ("IntersectionObserver" in window) {
    var io2 = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) { animateCount(e.target); io2.unobserve(e.target); }
      });
    }, { threshold: 0.5 });
    nums.forEach(function (n) { io2.observe(n); });
  }

  // ---- Smooth scroll for in-page anchors (with sticky-nav offset) ----
  document.querySelectorAll('a[href^="#"]').forEach(function (a) {
    a.addEventListener("click", function (ev) {
      var id = a.getAttribute("href");
      if (id.length < 2) return;
      var target = document.querySelector(id);
      if (!target) return;
      ev.preventDefault();
      var y = target.getBoundingClientRect().top + window.pageYOffset - 72;
      window.scrollTo({ top: y, behavior: "smooth" });
      var links = document.querySelector(".nav__links");
      if (links) links.classList.remove("open");
    });
  });

  // ---- Close mobile menu on outside click ----
  document.addEventListener("click", function (e) {
    var links = document.querySelector(".nav__links");
    var burger = document.querySelector(".nav__burger");
    if (!links || !burger) return;
    if (links.classList.contains("open") &&
        !links.contains(e.target) && !burger.contains(e.target)) {
      links.classList.remove("open");
    }
  });
})();
