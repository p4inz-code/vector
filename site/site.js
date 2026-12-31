(function () {
  function applyThemeChoice(mode) {
    localStorage.setItem('vector-theme', mode);
    if (mode === 'light' || mode === 'dark') {
      document.documentElement.setAttribute('data-theme', mode);
    } else {
      document.documentElement.removeAttribute('data-theme');
    }
    document.querySelectorAll('[data-theme-set]').forEach(function (btn) {
      btn.setAttribute('aria-pressed', String(btn.getAttribute('data-theme-set') === mode));
    });
  }

  applyThemeChoice(localStorage.getItem('vector-theme') || 'system');

  document.querySelectorAll('[data-theme-set]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      applyThemeChoice(btn.getAttribute('data-theme-set') || 'system');
    });
  });

  var headerToggle = document.getElementById('header-theme-btn');
  if (headerToggle) {
    headerToggle.addEventListener('click', function () {
      var cur = document.documentElement.getAttribute('data-theme');
      if (!cur) {
        cur = window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
      }
      applyThemeChoice(cur === 'dark' ? 'light' : 'dark');
    });
  }

  // Responsive mobile navigation drawer
  var menuBtn = document.getElementById('mobile-menu-btn');
  var mobileNav = document.getElementById('mobile-nav');
  if (menuBtn && mobileNav) {
    function setMenuOpen(open) {
      mobileNav.hidden = !open;
      menuBtn.setAttribute('aria-expanded', String(open));
    }
    menuBtn.addEventListener('click', function () {
      setMenuOpen(mobileNav.hidden);
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && !mobileNav.hidden) {
        setMenuOpen(false);
        menuBtn.focus();
      }
    });
    mobileNav.querySelectorAll('a').forEach(function (lnk) {
      lnk.addEventListener('click', function () { setMenuOpen(false); });
    });
  }

  document.querySelectorAll('[data-copy-target]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var id = btn.getAttribute('data-copy-target');
      var el = id ? document.getElementById(id) : null;
      if (!el) return;
      navigator.clipboard?.writeText(el.textContent || '');
      var orig = btn.textContent;
      btn.textContent = 'Copied';
      setTimeout(function () { btn.textContent = orig; }, 1200);
    });
  });

  // Modules & Guide filter + phase tabs
  var modFilter = document.getElementById('mod-filter');
  var modRows = Array.from(document.querySelectorAll('#mod-tbody tr'));
  var modCountEl = document.getElementById('mod-count');
  var activePhase = 'all';

  function applyModuleFilters() {
    if (!modRows.length) return;
    var q = modFilter ? modFilter.value.trim().toLowerCase() : '';
    var shown = 0;
    modRows.forEach(function (tr) {
      var phase = (tr.getAttribute('data-phase') || tr.children[2]?.textContent || '').toLowerCase();
      var phaseMatch = activePhase === 'all' || phase.indexOf(activePhase) !== -1;
      var textMatch = !q || tr.textContent.toLowerCase().indexOf(q) !== -1;
      var ok = phaseMatch && textMatch;
      tr.hidden = !ok;
      if (ok) shown++;
    });
    if (modCountEl) modCountEl.textContent = shown + ' shown';
  }

  if (modFilter) {
    modFilter.addEventListener('input', applyModuleFilters);
  }
  document.querySelectorAll('[data-phase-filter]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      activePhase = btn.getAttribute('data-phase-filter') || 'all';
      document.querySelectorAll('[data-phase-filter]').forEach(function (b) {
        b.setAttribute('aria-pressed', String(b === btn));
        b.classList.toggle('primary', b === btn);
      });
      applyModuleFilters();
    });
  });

  // Security page Runtime Guard Inspector
  var guardButtons = document.querySelectorAll('.guard-btn[data-guard]');
  if (guardButtons.length) {
    var guardData = {
      veccase2: {
        title: 'App-Bound VECCASE2 Vaults',
        desc: 'Saved .veccase archives derive their 256-bit AES-GCM key from your password (310,000 PBKDF2-SHA512 iterations) plus Vector internal app context via HKDF-SHA256. Keys are cleared with CryptographicOperations.ZeroMemory.',
        verify: 'dotnet test --filter VectorCase_RoundTripsAllDataAndExportsAllFormats'
      },
      args: {
        title: 'Target Validation & -- Separation',
        desc: 'PythonBridge.IsValidTarget rejects leading dashes, whitespace, quotes, and control characters, then passes arguments via ProcessStartInfo.ArgumentList. CLI tools (nmap, whois) receive -- before target.',
        verify: 'python -m unittest discover -s engine/tests -v'
      },
      ssrf: {
        title: 'NetGuard SSRF & Redirect Blocker',
        desc: 'engine/net_guard.py checks IP globalness on DNS resolution and across up to 3 manual HTTP redirect hops (allow_redirects=False), blocking loopback, RFC1918, and link-local 169.254.0.0/16 metadata destinations.',
        verify: 'python -m unittest engine/tests/test_engine.py'
      },
      secrets: {
        title: 'Redacted JS Secret Evidence & ReDoS Caps',
        desc: 'js_secrets enforces 1.5 MB streaming caps per bundle, linear regex patterns, Shannon entropy checks, and partial masking (AKIA••••1234) so exported SARIF/JSON reports never leak raw keys.',
        verify: 'python -m unittest engine/tests/test_engine.py'
      },
      csv: {
        title: 'CSV Formula Injection Guard',
        desc: 'CSV exports inspect every string cell and prefix leading =, +, -, and @ characters with a single quote to neutralize spreadsheet formula execution.',
        verify: 'dotnet test --filter ExportCsv_NeutralizesFormulaInjection'
      },
      consent: {
        title: 'Explicit Authorization Gate',
        desc: 'Interactive, batch, IOC pivot, and scheduled monitor scans require explicit authorization confirmation in AuthConsentDialog before invoking PythonBridge.',
        verify: 'Enforced in ScanPage.OnStartScan and ScanPage.OnToggleWatch'
      }
    };

    var gTitle = document.getElementById('g-title');
    var gDesc = document.getElementById('g-desc');
    var gVerify = document.getElementById('g-verify');
    guardButtons.forEach(function (btn) {
      btn.addEventListener('click', function () {
        var key = btn.getAttribute('data-guard');
        var item = key ? guardData[key] : null;
        if (!item) return;
        guardButtons.forEach(function (b) { b.setAttribute('aria-pressed', String(b === btn)); });
        if (gTitle) gTitle.textContent = item.title;
        if (gDesc) gDesc.textContent = item.desc;
        if (gVerify) gVerify.textContent = 'Check: ' + item.verify;
      });
    });
  }
})();
