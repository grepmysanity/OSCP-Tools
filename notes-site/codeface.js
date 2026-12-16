/* Code-block legibility: dim comments, tint fill-in placeholders. UI-only.
   It only wraps existing characters in spans and never adds or removes text,
   so copy.js (which copies code.textContent) still yields the exact command. */
(() => {
  'use strict';
  // $VAR, ${VAR}, %VAR% — deliberately not <...> (would catch XML/XXE tags).
  const PH = /(\$\{[A-Za-z_]\w*\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%)/g;

  function commentStart(line) {
    const full = line.match(/^(\s*)(#|REM\b|rem\b)/);         // whole-line comment
    if (full) return full[1].length;
    let inS = false, inD = false;                              // trailing #, quote-aware
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (c === "'" && !inD) inS = !inS;
      else if (c === '"' && !inS) inD = !inD;
      else if (c === '#' && !inS && !inD && i > 0 && /\s/.test(line[i - 1])) return i;
    }
    return -1;
  }

  function appendCode(frag, text) {
    let last = 0, m;
    PH.lastIndex = 0;
    while ((m = PH.exec(text))) {
      if (m.index > last) frag.appendChild(document.createTextNode(text.slice(last, m.index)));
      const span = document.createElement('span');
      span.className = 'ph';
      span.textContent = m[0];
      frag.appendChild(span);
      last = m.index + m[0].length;
    }
    if (last < text.length) frag.appendChild(document.createTextNode(text.slice(last)));
  }

  document.querySelectorAll('pre:not([data-reference-output]) > code').forEach(code => {
    if ([...code.childNodes].some(n => n.nodeType !== 3)) return;   // plain-text blocks only
    const src = code.textContent;
    if (!src) return;
    const frag = document.createDocumentFragment();
    const lines = src.split('\n');
    lines.forEach((line, i) => {
      const ci = commentStart(line);
      if (ci === -1) {
        appendCode(frag, line);
      } else {
        if (ci > 0) appendCode(frag, line.slice(0, ci));
        const cm = document.createElement('span');
        cm.className = 'cmt';
        cm.textContent = line.slice(ci);
        frag.appendChild(cm);
      }
      if (i < lines.length - 1) frag.appendChild(document.createTextNode('\n'));
    });
    code.replaceChildren(frag);
  });
})();
