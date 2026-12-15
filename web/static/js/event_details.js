/**
 * Event Details Formatter
 * Handles JSON formatting, payload visualization, and command extraction
 */

document.addEventListener('DOMContentLoaded', function() {
  // Format JSON metadata/payloads
  formatJSON();

  // Add copy-to-clipboard functionality
  addCopyButtons();

  // Extract and highlight commands and payloads
  highlightPayloads();

  // Make table rows expandable
  makeRowsExpandable();
});

/**
 * Format JSON objects with proper indentation
 */
function formatJSON() {
  const jsonElements = document.querySelectorAll('[data-json], pre.json-box, #metadata, #evidence-json');

  jsonElements.forEach(el => {
    try {
      const content = el.textContent.trim();
      if (content.startsWith('{') || content.startsWith('[')) {
        const parsed = JSON.parse(content);
        const formatted = JSON.stringify(parsed, null, 2);
        el.textContent = formatted;
        el.classList.add('formatted-json');
      }
    } catch (e) {
      // Not JSON, skip
    }
  });
}

/**
 * Add copy-to-clipboard buttons to code blocks
 */
function addCopyButtons() {
  const codeBlocks = document.querySelectorAll('pre');

  codeBlocks.forEach(block => {
    const btn = document.createElement('button');
    btn.textContent = 'Copy';
    btn.className = 'copy-btn';
    btn.addEventListener('click', () => {
      const text = block.textContent;
      navigator.clipboard.writeText(text).then(() => {
        btn.textContent = 'Copied!';
        setTimeout(() => btn.textContent = 'Copy', 2000);
      });
    });
    block.parentElement.style.position = 'relative';
    block.parentElement.appendChild(btn);
  });
}

/**
 * Highlight potential payloads and commands in logs
 */
function highlightPayloads() {
  const patterns = {
    'sql-injection': /(?:union|select|insert|update|delete|drop|create|alter|exec|execute|script)\s+(?:from|into|table|database|*)/gi,
    'command-injection': /(?:;|&&|\|\||`|\$\(|\/bin\/(?:bash|sh|zsh)|nc|ncat|netcat)/gi,
    'xss': /(?:javascript:|onerror=|onclick=|<script|eval\()/gi,
    'path-traversal': /(?:\.\.\/|\.\.\\|%2e%2e\/|%2e%2e\\)/gi,
    'ldap-injection': /(?:\*\)|\(&)/gi
  };

  const logBox = document.querySelector('.log-box, .message-box');
  if (!logBox) return;

  let content = logBox.textContent;
  let highlighted = content;

  for (const [type, pattern] of Object.entries(patterns)) {
    if (pattern.test(content)) {
      const marker = document.createElement('div');
      marker.className = 'payload-indicator';
      marker.innerHTML = `⚠️ <strong>${type.replace('-', ' ').toUpperCase()}</strong> pattern detected`;
      logBox.parentElement.insertBefore(marker, logBox);
    }
  }
}

/**
 * Extract command information from logs
 */
function extractCommands() {
  const commands = [];
  const logText = document.querySelector('.log-box')?.textContent || '';

  // Look for common command patterns
  const patterns = [
    /sudo\s+(.+?)(?:\n|$)/gi,
    /cmd\s*=\s*['"](.*?)['"]|\bcmd\s+(.+?)(?:\n|$)/gi,
    /command\s*=\s*['"](.*?)['"]|\bcommand\s+(.+?)(?:\n|$)/gi,
    /exec\s*\(\s*['"](.*?)['"]|\bexec\s+(.+?)(?:\n|$)/gi,
  ];

  patterns.forEach(pattern => {
    let match;
    while ((match = pattern.exec(logText)) !== null) {
      const cmd = match[1] || match[2] || match[3] || match[4];
      if (cmd && !commands.includes(cmd)) {
        commands.push(cmd);
      }
    }
  });

  return commands;
}

/**
 * Extract payloads from event data
 */
function extractPayloads() {
  const payloads = [];
  const messageEl = document.querySelector('.message-box');
  const rawLogEl = document.querySelector('.log-box');

  // Look for encoded payloads
  const text = (messageEl?.textContent || '') + ' ' + (rawLogEl?.textContent || '');

  // Base64 detection
  const base64Pattern = /(?:[A-Za-z0-9+/]{20,}={0,2})/g;
  const matches = text.match(base64Pattern);

  if (matches) {
    payloads.push(...new Set(matches.filter(m => m.length > 50)));
  }

  return payloads;
}

/**
 * Make data rows expandable for detailed view
 */
function makeRowsExpandable() {
  const rows = document.querySelectorAll('table tbody tr.clickable-row');

  rows.forEach(row => {
    row.addEventListener('mouseover', function() {
      this.style.backgroundColor = '#1a2a40';
    });

    row.addEventListener('mouseout', function() {
      this.style.backgroundColor = '';
    });
  });
}

/**
 * Format timestamp to human readable format
 */
function formatTimestamp(timestamp) {
  const date = new Date(timestamp);
  return date.toLocaleString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    timeZoneName: 'short'
  });
}

/**
 * Create payload visualization panel
 */
function createPayloadPanel() {
  const commands = extractCommands();
  const payloads = extractPayloads();

  if (commands.length === 0 && payloads.length === 0) return;

  const panel = document.createElement('article');
  panel.className = 'panel';
  panel.innerHTML = '<h3>Extracted Indicators</h3>';

  if (commands.length > 0) {
    const cmdSection = document.createElement('div');
    cmdSection.innerHTML = '<h4>Commands Executed</h4>';
    const list = document.createElement('ul');
    commands.forEach(cmd => {
      const li = document.createElement('li');
      li.innerHTML = `<code>${escapeHtml(cmd)}</code>`;
      list.appendChild(li);
    });
    cmdSection.appendChild(list);
    panel.appendChild(cmdSection);
  }

  if (payloads.length > 0) {
    const paySection = document.createElement('div');
    paySection.innerHTML = '<h4>Detected Payloads</h4>';
    const list = document.createElement('ul');
    payloads.slice(0, 5).forEach(payload => {
      const li = document.createElement('li');
      li.innerHTML = `<code>${escapeHtml(payload)}</code>`;
      list.appendChild(li);
    });
    if (payloads.length > 5) {
      const li = document.createElement('li');
      li.innerHTML = `<em>+${payloads.length - 5} more payloads</em>`;
      list.appendChild(li);
    }
    paySection.appendChild(list);
    panel.appendChild(paySection);
  }

  const mainContent = document.querySelector('.content');
  mainContent.appendChild(panel);
}

/**
 * Escape HTML to prevent XSS
 */
function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}

/**
 * Export event details to JSON
 */
function exportEventJSON() {
  const eventData = {
    timestamp: document.querySelector('dt:contains("Event Timestamp")?.nextSibling?.textContent'),
    type: document.querySelector('[data-event-type]')?.textContent,
    source: document.querySelector('[data-event-source]')?.textContent,
    commands: extractCommands(),
    payloads: extractPayloads(),
  };

  const blob = new Blob([JSON.stringify(eventData, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `event-${Date.now()}.json`;
  a.click();
}

// Expose functions to global scope if needed
window.eventDetails = {
  extractCommands,
  extractPayloads,
  exportEventJSON,
  formatJSON,
  highlightPayloads
};
