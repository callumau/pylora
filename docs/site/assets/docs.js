(() => {
  const root = document.documentElement
  const stored = localStorage.getItem('pylora-docs-theme')
  if (stored === 'light' || stored === 'dark') {
    root.setAttribute('data-theme', stored)
  }

  const themeBtn = document.getElementById('theme-toggle')
  const syncThemeLabel = () => {
    if (!themeBtn) return
    const isLight = root.getAttribute('data-theme') === 'light'
    themeBtn.textContent = isLight ? 'Dark' : 'Light'
    themeBtn.setAttribute('aria-label', `Switch to ${isLight ? 'dark' : 'light'} theme`)
  }
  syncThemeLabel()
  themeBtn?.addEventListener('click', () => {
    const next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light'
    root.setAttribute('data-theme', next)
    localStorage.setItem('pylora-docs-theme', next)
    syncThemeLabel()
  })

  // Mobile sidebar drawer
  const menuBtn = document.getElementById('menu-toggle')
  const sidebar = document.getElementById('sidebar')
  menuBtn?.addEventListener('click', () => sidebar?.classList.toggle('open'))
  sidebar?.addEventListener('click', e => {
    if (e.target.closest('a')) sidebar.classList.remove('open')
  })

  // Copy buttons for code blocks
  document.querySelectorAll('pre').forEach(pre => {
    const code = pre.querySelector('code')
    if (!code) return
    const btn = document.createElement('button')
    btn.type = 'button'
    btn.className = 'copy-btn'
    btn.textContent = 'Copy'
    btn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(code.textContent || '')
        btn.textContent = 'Copied'
        setTimeout(() => { btn.textContent = 'Copy' }, 1400)
      } catch {
        btn.textContent = 'Failed'
      }
    })
    pre.appendChild(btn)
  })

  // Screenshot zoom lightbox
  const lightbox = document.createElement('div')
  lightbox.className = 'modal-backdrop'
  lightbox.setAttribute('role', 'dialog')
  lightbox.setAttribute('aria-label', 'Enlarged screenshot')
  const lbImg = document.createElement('img')
  lbImg.className = 'lightbox-img'
  lightbox.appendChild(lbImg)
  document.body.appendChild(lightbox)
  lightbox.addEventListener('click', () => lightbox.classList.remove('open'))
  document.querySelectorAll('.figure img').forEach(img => {
    img.addEventListener('click', () => {
      lbImg.src = img.src
      lbImg.alt = img.alt
      lightbox.classList.add('open')
    })
  })

  // Quick search index across docs pages
  const INDEX = [
    { title: 'Overview & Highlights', page: 'index.html', desc: 'What Pylora is, launcher-first architecture, encrypted Git vaults, and quick links.' },
    { title: 'Getting Started & Initial Setup', page: 'getting-started.html', desc: 'Install Pylora, pick your external terminal, create your first vault, import ~/.ssh/config, and launch.' },
    { title: 'Interface Layout & Key Features', page: 'interface.html', desc: '3-pane workspace, Command Palette (Ctrl+K), SSH Port Forwards (-L/-R/-D), Session Logs, Serial, Network Utilities, Containers & WSL.' },
    { title: 'SSH Port Forwards, SFTP & Agent Forwarding', page: 'interface.html#port-forwards', desc: 'Configure Local (-L), Remote (-R), SOCKS5 (-D) tunnels, opt-in ForwardAgent, SFTP launch, Duplicate, and Quick Connect.' },
    { title: 'Switch & SSH Keep-Alive (Idle Timeout Cap)', page: 'interface.html#keep-alive', desc: 'Keep Cisco/Huawei switch VTY and SSH sessions open while active, pausing keep-alive after a configurable idle period.' },
    { title: 'Session Logging & VT100 Transcripts', page: 'interface.html#session-logging', desc: 'Lossless .raw streams, VT100-cleaned .log transcripts, asciicast v2 .cast, and automatic secret redaction.' },
    { title: 'Network Utilities, Serial, AI Terminal & Containers', page: 'interface.html#local-tools', desc: 'Built-in AI Terminal, Continuous Ping, Traceroute, TCP/DNS checks, USB Serial discovery, and Docker/Podman/K8s/WSL.' },
    { title: 'Keyboard Shortcuts & Themes', page: 'interface.html#shortcuts-themes', desc: 'Ctrl+K Command Palette, Ctrl+Shift+A AI Co-Pilot toggle, j/k navigation, and 12 bundled desktop themes.' },
    { title: 'Multi-Team Setup & Secrets', page: 'teams-and-secrets.html', desc: 'Shared Git vaults, local overlays, {{ var.name }} precedence, Hybrid PQC multi-recipient keys, and 11 secret providers.' },
    { title: 'Secret Provider URI Reference', page: 'teams-and-secrets.html#secret-providers', desc: 'Exact URI formats for 1Password (op://), Bitwarden (bw://), KeePassXC, pass, OS Keychain, SSH Agent, and more.' },
    { title: 'Rotating Team Keys & Offboarding', page: 'teams-and-secrets.html#key-rotation', desc: 'Remove a recipient and re-encrypt the vault master key (--rotate) safely.' },
    { title: 'Security Architecture', page: 'security.html', desc: 'Hybrid PQC (ML-KEM-1024 + X25519, ML-DSA-87 + Ed25519), XChaCha20-Poly1305 AAD, SSH_ASKPASS, zero argv leaks.' },
    { title: 'How to Keep Yourself Secure', page: 'security.html#keep-yourself-secure', desc: 'Operator security checklist: verifying releases, PR reviews on shared vaults, host keys, hardware keys, and local logs.' },
    { title: 'Integrated AI-Assisted Terminal (pi.dev & AI CLIs)', page: 'mcp-ai.html#ai-terminal', desc: 'Local & SSH interactive terminal with pi.dev/Claude/Codex/Gemini/OpenCode/Ollama, read-only exploration, Autofill / Approve & Run cards, and per-host policies.' },
    { title: 'MCP & AI Agents Guide', page: 'mcp-ai.html#mcp-overview', desc: 'Connect Claude Desktop, Cursor, Antigravity, or Paseo to pylora mcp with read-only defaults and audit logs.' },
    { title: 'MCP Best Practices & Read-Only Guard', page: 'mcp-ai.html#best-practices', desc: 'Avoid AI mistakes with network-read-only allowlists, PTY config-mode prompt guard, scope allowlists, and custom deny regexes.' },
  ]

  const searchModal = document.createElement('div')
  searchModal.className = 'modal-backdrop'
  searchModal.setAttribute('role', 'dialog')
  searchModal.setAttribute('aria-label', 'Search documentation')
  searchModal.innerHTML = `
    <div class="search-box">
      <input class="search-input" type="search" placeholder="Search Pylora docs (e.g. AI terminal, keep-alive, quick connect, tunnels, 1Password, PQC)..." aria-label="Search documentation">
      <div class="search-results"></div>
    </div>
  `
  document.body.appendChild(searchModal)
  const searchInput = searchModal.querySelector('.search-input')
  const searchResults = searchModal.querySelector('.search-results')

  const renderResults = q => {
    const query = q.trim().toLowerCase()
    const hits = query
      ? INDEX.filter(i => `${i.title} ${i.desc}`.toLowerCase().includes(query))
      : INDEX
    searchResults.innerHTML = hits.length
      ? hits.map(i => `<a class="search-item" href="${i.page}"><strong>${i.title}</strong><small>${i.desc}</small></a>`).join('')
      : '<p style="padding:12px;color:var(--text-muted);margin:0;">No matching guides found.</p>'
  }

  const openSearch = () => {
    renderResults('')
    searchModal.classList.add('open')
    searchInput.value = ''
    setTimeout(() => searchInput.focus(), 20)
  }

  document.getElementById('search-trigger')?.addEventListener('click', openSearch)
  searchModal.addEventListener('click', e => {
    if (e.target === searchModal) searchModal.classList.remove('open')
  })
  searchInput.addEventListener('input', () => renderResults(searchInput.value))

  document.addEventListener('keydown', e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault()
      openSearch()
    } else if (e.key === 'Escape') {
      lightbox.classList.remove('open')
      searchModal.classList.remove('open')
      sidebar?.classList.remove('open')
    }
  })
})()
