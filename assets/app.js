/* درع — واجهة المستخدم */
(function () {
  'use strict';
  const D = window.Dara;
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const ICON = { ok: 'i-check', info: 'i-info', warn: 'i-alert', danger: 'i-x', bad: 'i-x' };

  function icon(id) { return `<svg aria-hidden="true"><use href="#${id}"/></svg>`; }
  function esc(s) { return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }

  /* ---------- التنقل ---------- */
  const VIEWS = ['home', 'scan', 'link', 'crypt', 'lab'];
  function route() {
    const name = (location.hash || '#home').slice(1).split('/')[0];
    const view = VIEWS.includes(name) ? name : 'home';
    $$('[data-view]').forEach((v) => { v.hidden = v.dataset.view !== view; });
    $$('[data-nav]').forEach((a) => {
      if (a.dataset.nav === view) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    });
    const titles = { home: 'درع — افحص، تحقّق، شفّر', scan: 'فحص ملف — درع', link: 'فحص رابط — درع', crypt: 'تشفير وفك تشفير — درع', lab: 'مختبر التشفير — درع' };
    document.title = titles[view];
    window.scrollTo(0, 0);
  }
  window.addEventListener('hashchange', route);

  /* ---------- أدوات عامة ---------- */
  let toastTimer;
  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg; t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.hidden = true; }, 2200);
  }
  async function copy(text) {
    try { await navigator.clipboard.writeText(text); }
    catch (e) {
      const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select();
      document.execCommand('copy'); ta.remove();
    }
    toast('تم النسخ');
  }
  document.addEventListener('click', (e) => {
    const b = e.target.closest('[data-copy]');
    if (b) copy($(b.dataset.copy).textContent.trim());
  });
  function download(data, name, type) {
    const url = URL.createObjectURL(new Blob([data], { type: type || 'application/octet-stream' }));
    const a = document.createElement('a');
    a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }
  async function readFile(file) {
    if (file.size > D.MAX_SIZE) throw new Error('الملف أكبر من 50 ميجابايت، اختر ملفاً أصغر.');
    return new Uint8Array(await file.arrayBuffer());
  }
  function animateHash(el, hex) {
    if (reduceMotion) { el.textContent = hex; return; }
    const chars = '0123456789abcdef';
    const start = performance.now(), dur = 650;
    function frame(now) {
      const p = Math.min(1, (now - start) / dur);
      const fixed = Math.floor(p * hex.length);
      let s = hex.slice(0, fixed);
      for (let i = fixed; i < hex.length; i++) s += chars[(Math.random() * 16) | 0];
      el.textContent = s;
      if (p < 1) requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }
  function verdictHTML(level, title, text) {
    return `${icon(ICON[level])}<div><h2>${esc(title)}</h2><p>${esc(text)}</p></div>`;
  }

  /* ---------- مناطق الإفلات ---------- */
  const dropHandlers = {};
  $$('[data-drop]').forEach((zone) => {
    const input = $('input[type=file]', zone);
    const fire = (file) => { if (file && dropHandlers[zone.dataset.drop]) dropHandlers[zone.dataset.drop](file, zone); };
    input.addEventListener('change', () => { fire(input.files[0]); input.value = ''; });
    zone.addEventListener('dragover', (e) => { e.preventDefault(); zone.classList.add('is-over'); });
    zone.addEventListener('dragleave', () => zone.classList.remove('is-over'));
    zone.addEventListener('drop', (e) => { e.preventDefault(); zone.classList.remove('is-over'); fire(e.dataTransfer.files[0]); });
  });

  /* ---------- فحص ملف ---------- */
  let currentHash = null;
  dropHandlers.home = (file) => { location.hash = '#scan'; scanFile(file); };
  dropHandlers.scan = (file) => scanFile(file);

  async function scanFile(file) {
    const zone = $('[data-drop="scan"]');
    let bytes;
    try { bytes = await readFile(file); } catch (err) { toast(err.message); return; }
    const hash = await D.sha256(bytes);
    const r = D.inspectFile(bytes, file.name);
    currentHash = hash;

    zone.classList.add('is-compact');
    $('strong', zone).textContent = file.name;
    $('span', zone).innerHTML = '<u>افحص ملفاً آخر</u>';

    const titles = {
      ok: ['لا توجد علامات خطر ظاهرة', 'نوع الملف يطابق امتداده. هذا لا يضمن خلوّه من الفيروسات، لكنه لا يحمل الحيل المعروفة.'],
      info: ['انتبه لهذه الملاحظة', 'لم نجد علامة خطر مباشرة، لكن هناك ما يجب أن تعرفه.'],
      warn: ['كن حذراً مع هذا الملف', 'وجدنا علامات تستحق الانتباه قبل فتحه.'],
      danger: ['لا تفتح هذا الملف', 'الملف يحاول إخفاء حقيقته، وهذه علامة احتيال واضحة.'],
    }[r.level];
    const v = $('#scan-verdict');
    v.dataset.level = r.level;
    v.innerHTML = verdictHTML(r.level, titles[0], titles[1]);
    $('#scan-reasons').innerHTML = r.reasons.map((x) => `<li data-s="${x.level}">${icon(ICON[x.level])}<span>${esc(x.text)}</span></li>`).join('');
    $('#scan-facts').innerHTML = [
      ['اسم الملف', file.name],
      ['الحجم', D.formatSize(file.size)],
      ['النوع الحقيقي من المحتوى', r.type],
      ['الامتداد', r.ext ? '.' + r.ext : 'بدون امتداد'],
    ].map(([k, val]) => `<div><dt>${k}</dt><dd dir="auto">${esc(val)}</dd></div>`).join('');
    animateHash($('#scan-hash'), hash);
    $('#scan-vt').href = 'https://www.virustotal.com/gui/file/' + hash;
    $('#scan-result').hidden = false;
    $('#compare-out').hidden = true;
    compareWithHash();
  }

  $$('[data-compare]').forEach((b) => b.addEventListener('click', () => {
    $$('[data-compare]').forEach((x) => x.setAttribute('aria-selected', String(x === b)));
    $$('[data-compare-panel]').forEach((p) => { p.hidden = p.dataset.comparePanel !== b.dataset.compare; });
    $('#compare-out').hidden = true;
    if (b.dataset.compare === 'hash') compareWithHash();
  }));

  function showMatch(el, same, text) {
    el.dataset.s = same === null ? 'info' : same ? 'ok' : 'bad';
    el.innerHTML = icon(same === null ? 'i-info' : same ? 'i-check' : 'i-x') + '<p>' + text + '</p>';
    el.hidden = false;
  }
  function compareWithHash() {
    const val = $('#compare-hash').value.trim();
    const out = $('#compare-out');
    if (!val || !currentHash) { out.hidden = true; return; }
    try {
      const h = D.normalizeHash(val);
      if (h === currentHash) showMatch(out, true, 'متطابقة — <span>الملف هو نفسه الأصلي ولم يتغير منه بايت واحد.</span>');
      else showMatch(out, false, 'غير متطابقة — <span>الملف ليس نفس الأصلي: إما تعدّل، أو تلف أثناء التنزيل، أو أنه ملف آخر.</span>');
    } catch (err) { showMatch(out, null, `<span>${esc(err.message)}</span>`); }
  }
  $('#compare-hash').addEventListener('input', compareWithHash);
  dropHandlers.compare = async (file, zone) => {
    if (!currentHash) return;
    let bytes;
    try { bytes = await readFile(file); } catch (err) { toast(err.message); return; }
    const h = await D.sha256(bytes);
    $('strong', zone).textContent = file.name;
    const out = $('#compare-out');
    if (h === currentHash) showMatch(out, true, 'الملفان متطابقان — <span>نفس البصمة تماماً، حتى لو اختلف الاسم.</span>');
    else showMatch(out, false, `الملفان مختلفان — <span>بصمة الملف الثاني تبدأ بـ <code dir="ltr">${h.slice(0, 16)}…</code></span>`);
  };

  /* ---------- فحص رابط ---------- */
  function checkLink(value) {
    const out = $('#link-result');
    let r;
    try { r = D.checkUrl(value); }
    catch (err) { out.hidden = false; $('#link-verdict').dataset.level = 'info'; $('#link-verdict').innerHTML = verdictHTML('info', 'تعذّر قراءة الرابط', err.message); $('#link-anatomy').hidden = true; $('#link-checks').innerHTML = ''; return; }
    const titles = {
      ok: ['لا توجد علامات احتيال ظاهرة', 'شكل الرابط سليم. تأكد مع ذلك أن الموقع هو الذي تقصده.'],
      warn: ['انتبه قبل فتح هذا الرابط', 'وجدنا علامات تستحق الحذر. لا تُدخل بياناتك إلا إذا كنت متأكداً من المصدر.'],
      bad: ['رابط مشبوه — لا تفتحه', 'الرابط يحمل علامات احتيال واضحة. لا تُدخل فيه كلمة سر أو بيانات بنكية.'],
    }[r.verdict];
    $('#link-verdict').dataset.level = r.verdict;
    $('#link-verdict').innerHTML = verdictHTML(r.verdict, titles[0], titles[1]);

    const href = r.href;
    const i = href.indexOf(r.host);
    const j = i + r.host.lastIndexOf(r.domain);
    const anatomy = i >= 0 && r.host.lastIndexOf(r.domain) >= 0
      ? esc(href.slice(0, j)) + `<span class="dom">${esc(r.domain)}</span>` + esc(href.slice(j + r.domain.length))
      : esc(href);
    $('#link-anatomy').hidden = false;
    $('#link-anatomy').innerHTML = anatomy + `<span class="cap">الموقع الحقيقي الذي سيفتحه المتصفح: <b dir="ltr">${esc(r.domain)}</b></span>`;
    $('#link-checks').innerHTML = r.checks.map((c) => `<li data-s="${c.status}">${icon(ICON[c.status])}<div><strong>${esc(c.title)}</strong><span>${esc(c.detail)}</span></div></li>`).join('');
    $('#link-vt').href = 'https://www.virustotal.com/gui/search/' + encodeURIComponent(encodeURIComponent(href));
    out.hidden = false;
  }
  $('#link-form').addEventListener('submit', (e) => { e.preventDefault(); checkLink($('#link-input').value); });
  $$('[data-example]').forEach((b) => b.addEventListener('click', () => { $('#link-input').value = b.dataset.example; checkLink(b.dataset.example); }));

  /* ---------- التشفير ---------- */
  const S = { what: 'text', dir: 'enc', method: 'password', file: null, fileBytes: null, key: null, detected: null };

  function setSeg(attr, val) { $$(`[data-${attr}]`).forEach((b) => b.setAttribute('aria-selected', String(b.dataset[attr] === val))); }
  $$('[data-what]').forEach((b) => b.addEventListener('click', () => { S.what = b.dataset.what; resetCrypt(); }));
  $$('[data-dir]').forEach((b) => b.addEventListener('click', () => { S.dir = b.dataset.dir; resetCrypt(); }));
  $('#method-switch').addEventListener('click', () => { S.method = S.method === 'password' ? 'keyfile' : 'password'; renderCrypt(); });

  function resetCrypt() {
    S.file = null; S.fileBytes = null; S.key = null; S.detected = null;
    $('#crypt-text').value = '';
    $('#crypt-chip').hidden = true;
    $('[data-drop="crypt"]').hidden = false;
    $('#crypt-out').hidden = true;
    $('#crypt-error').hidden = true;
    $('#keyfile-pick').lastChild.textContent = 'اختر ملف المفتاح';
    renderCrypt();
  }

  function effectiveMethod() { return S.dir === 'dec' && S.detected ? S.detected : S.method; }

  function renderCrypt() {
    setSeg('what', S.what); setSeg('dir', S.dir);
    const enc = S.dir === 'enc';
    $$('[data-show]').forEach((el) => { el.hidden = el.dataset.show !== S.what; });
    $('#text-label').textContent = enc ? 'النص الذي تريد تشفيره' : 'الصق النص المشفّر (يبدأ بـ DARA:)';
    $('#crypt-text').placeholder = enc ? 'اكتب رسالتك هنا' : 'DARA:…';
    $('#crypt-text').dir = enc ? 'auto' : 'ltr';
    $('#crypt-file-label').textContent = enc ? 'اختر الملف أو الصورة' : 'اختر الملف المشفّر (.dara)';
    $('#crypt-file-hint').textContent = enc ? 'أي نوع، حتى 50 ميجابايت' : 'الملف الذي أنشأه درع عند التشفير';

    const m = effectiveMethod();
    $('#secret-password').hidden = m !== 'password';
    $('#secret-key').hidden = m !== 'keyfile';
    $('#pw-meter').hidden = !enc;
    $('#crypt-password').autocomplete = enc ? 'new-password' : 'current-password';
    $('#keyfile-pick').hidden = enc;
    $('#keyfile-text').textContent = enc
      ? 'سيُنشئ درع مفتاحاً عشوائياً (256 بت) وتنزّله كملف. احفظه في مكان منفصل عن الملف المشفّر.'
      : 'هذا المحتوى مقفل بملف مفتاح. اختر ملف المفتاح (.json) الذي نزّلته عند التشفير.';
    $('#method-switch').hidden = !enc;
    $('#method-switch').textContent = S.method === 'password' ? 'استخدم ملف مفتاح بدل كلمة السر' : 'استخدم كلمة سر بدل ملف المفتاح';

    const label = enc ? (S.what === 'text' ? 'شفّر النص' : 'شفّر الملف') : 'فك التشفير';
    $('#crypt-submit').innerHTML = icon(enc ? 'i-lock' : 'i-unlock') + `<span>${label}</span>`;
  }

  // كلمة السر
  $('#pw-toggle').addEventListener('click', () => {
    const p = $('#crypt-password'); const show = p.type === 'password';
    p.type = show ? 'text' : 'password';
    $('#pw-toggle span').textContent = show ? 'إخفاء' : 'إظهار';
    $('#pw-toggle').setAttribute('aria-pressed', String(show));
  });
  $('#crypt-password').addEventListener('input', () => {
    const s = D.passwordStrength($('#crypt-password').value);
    $('#pw-meter').dataset.level = s.level;
    $('#pw-meter span').textContent = s.level ? `${s.label} · تُكسر في ${s.time}` : '';
  });

  // كشف طريقة القفل عند فك نص
  $('#crypt-text').addEventListener('input', () => {
    if (S.dir !== 'dec') return;
    S.detected = D.textMode($('#crypt-text').value);
    renderCrypt();
  });

  dropHandlers.crypt = async (file) => {
    $('#crypt-error').hidden = true;
    $('#crypt-out').hidden = true;
    try { S.fileBytes = await readFile(file); } catch (err) { showError(err.message); return; }
    S.file = file;
    if (S.dir === 'dec') {
      try { S.detected = D.readHeader(S.fileBytes).mode; }
      catch (err) { S.detected = null; showError(err.message); }
    }
    const chip = $('#crypt-chip');
    const isImg = S.dir === 'enc' && /^image\//.test(file.type);
    const thumb = isImg ? `<img alt="" src="${URL.createObjectURL(file)}">` : `<span class="ic">${icon(S.dir === 'enc' ? 'i-file' : 'i-lock')}</span>`;
    chip.innerHTML = `${thumb}<div><strong>${esc(file.name)}</strong><span>${D.formatSize(file.size)}${S.dir === 'dec' && S.detected ? (S.detected === 'password' ? ' · مقفل بكلمة سر' : ' · مقفل بملف مفتاح') : ''}</span></div>`;
    chip.hidden = false;
    $('[data-drop="crypt"]').hidden = true;
    chip.onclick = () => { $('#crypt-file').click(); };
    chip.title = 'اضغط لاختيار ملف آخر';
    chip.style.cursor = 'pointer';
    renderCrypt();
  };

  $('#crypt-keyfile').addEventListener('change', async (e) => {
    const f = e.target.files[0]; e.target.value = '';
    if (!f) return;
    try {
      S.key = await D.importKey(await f.text());
      $('#keyfile-pick').lastChild.textContent = '✓ ' + f.name;
      $('#crypt-error').hidden = true;
    } catch (err) { S.key = null; showError(err.message); }
  });

  function showError(msg) { const el = $('#crypt-error'); el.textContent = msg; el.hidden = false; }

  $('#crypt-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('#crypt-error').hidden = true;
    const btn = $('#crypt-submit');
    const enc = S.dir === 'enc';
    const method = effectiveMethod();
    const password = $('#crypt-password').value;
    try {
      if (S.what === 'text' && !$('#crypt-text').value.trim()) throw new Error(enc ? 'اكتب النص الذي تريد تشفيره.' : 'الصق النص المشفّر أولاً.');
      if (S.what === 'file' && !S.fileBytes) throw new Error(enc ? 'اختر الملف أو الصورة أولاً.' : 'اختر الملف المشفّر أولاً.');
      if (method === 'password' && !password) throw new Error('اكتب كلمة السر.');
      if (!enc && method === 'keyfile' && !S.key) throw new Error('اختر ملف المفتاح.');

      btn.classList.add('is-busy');
      btn.querySelector('span').textContent = enc ? 'جارٍ التشفير…' : 'جارٍ فك التشفير…';
      let secret, keyJson = null;
      if (method === 'password') secret = { password };
      else if (enc) { const k = await D.generateKey(); keyJson = await D.exportKey(k); secret = { key: k }; }
      else secret = { key: S.key };

      if (S.what === 'text') {
        if (enc) renderTextEnc(await D.encryptText($('#crypt-text').value, secret), keyJson);
        else renderTextDec(await D.decryptText($('#crypt-text').value, secret));
      } else {
        if (enc) renderFileEnc(await D.encryptBytes(S.fileBytes, { name: S.file.name, type: S.file.type }, secret), keyJson);
        else renderFileDec(await D.decryptBytes(S.fileBytes, secret));
      }
    } catch (err) {
      showError(err.message);
    } finally {
      btn.classList.remove('is-busy');
      renderCrypt();
    }
  });

  function keyName() { return 'dara-key-' + new Date().toISOString().slice(0, 10) + '.json'; }
  function outBox(html) { const o = $('#crypt-out'); o.innerHTML = html; o.hidden = false; o.scrollIntoView({ behavior: reduceMotion ? 'auto' : 'smooth', block: 'nearest' }); return o; }

  function renderTextEnc(cipher, keyJson) {
    const o = outBox(`<h2>${icon('i-check')}تم تشفير النص</h2>
      <code class="cipher" id="cipher-out" dir="ltr">${esc(cipher)}</code>
      <div class="btns"><button class="btn btn-primary" type="button" data-copy="#cipher-out">${icon('i-copy')}نسخ النص المشفّر</button>
      ${keyJson ? `<button class="btn btn-ghost" type="button" id="dl-key">${icon('i-key')}نزّل ملف المفتاح</button>` : ''}</div>
      <p>${keyJson ? 'أرسل النص المشفّر، واحتفظ بملف المفتاح: بدونه لا يمكن فك التشفير.' : 'أرسل النص المشفّر لمن تريد، وأخبره بكلمة السر بطريقة أخرى (مكالمة مثلاً).'}</p>`);
    if (keyJson) $('#dl-key', o).onclick = () => download(keyJson, keyName(), 'application/json');
  }
  function renderTextDec(text) {
    outBox(`<h2>${icon('i-check')}تم فك التشفير</h2><div class="plain" id="plain-out" dir="auto">${esc(text)}</div>
      <div class="btns"><button class="btn btn-ghost" type="button" data-copy="#plain-out">${icon('i-copy')}نسخ النص</button></div>`);
  }
  function renderFileEnc(bytes, keyJson) {
    const name = D.safeName(S.file.name) + '.dara';
    const o = outBox(`<h2>${icon('i-check')}تم تشفير الملف</h2>
      ${keyJson ? `<ol class="steps"><li id="st-key"><button class="btn btn-primary" type="button" id="dl-key">${icon('i-key')}نزّل ملف المفتاح</button></li>
      <li id="st-file"><button class="btn btn-ghost" type="button" id="dl-file">${icon('i-download')}نزّل الملف المشفّر</button></li></ol>
      <p>احفظ ملف المفتاح بعيداً عن الملف المشفّر. من يملك الاثنين يستطيع فتحه.</p>`
      : `<div class="btns"><button class="btn btn-primary" type="button" id="dl-file">${icon('i-download')}نزّل ${esc(name)}</button></div>
      <p>الحجم ${D.formatSize(bytes.length)}. لا أحد يستطيع فتحه بدون كلمة السر، ولا حتى درع.</p>`}`);
    $('#dl-file', o).onclick = () => { download(bytes, name); const s = $('#st-file', o); if (s) s.classList.add('done'); };
    if (keyJson) $('#dl-key', o).onclick = () => { download(keyJson, keyName(), 'application/json'); $('#st-key', o).classList.add('done'); };
  }
  function renderFileDec(r) {
    const isImg = /^image\/(png|jpe?g|gif|webp|bmp)$/.test(r.type);
    const url = isImg ? URL.createObjectURL(new Blob([r.data], { type: r.type })) : null;
    const o = outBox(`<h2>${icon('i-check')}تم فك التشفير</h2>
      ${isImg ? `<img class="preview" alt="الصورة بعد فك التشفير" src="${url}">` : ''}
      <p>رجع الملف الأصلي «${esc(r.name)}» (${D.formatSize(r.data.length)}) بدون أي تغيير: التشفير المصادق يتحقق أنه لم يُعدَّل.</p>
      <div class="btns"><button class="btn btn-primary" type="button" id="dl-plain">${icon('i-download')}نزّل ${esc(r.name)}</button></div>`);
    $('#dl-plain', o).onclick = () => download(r.data, r.name, r.type);
  }

  /* ---------- المختبر ---------- */
  $$('[data-exp]').forEach((b) => b.addEventListener('click', () => {
    $$('[data-exp]').forEach((x) => x.setAttribute('aria-selected', String(x === b)));
    $$('[data-exp-panel]').forEach((p) => { p.hidden = p.dataset.expPanel !== b.dataset.exp; });
  }));

  const AR = 'ابتثجحخدذرزسشصضطظعغفقكلمنهوي';
  function renderCaesar() {
    const shift = +$('#caesar-shift').value;
    $('#caesar-shift-out').textContent = shift;
    $('#caesar-alpha').innerHTML = Array.from(AR, (c, i) => `<span><b>${c}</b><i>${AR[(i + shift) % AR.length]}</i></span>`).join('');
    const out = D.caesar($('#caesar-in').value, shift);
    $('#caesar-out').textContent = out;
    $('#caesar-brute').innerHTML = Array.from({ length: 27 }, (_, k) => {
      const guess = D.caesar(out, -(k + 1));
      return `<li${k + 1 === shift ? ' class="hit"' : ''}>${esc(guess)}</li>`;
    }).join('');
  }
  $('#caesar-in').addEventListener('input', renderCaesar);
  $('#caesar-shift').addEventListener('input', renderCaesar);

  async function renderHashLab() {
    const a = await D.sha256($('#hash-a').value), b = await D.sha256($('#hash-b').value);
    $('#hash-a-out').textContent = a;
    $('#hash-b-out').innerHTML = Array.from(b, (c, i) => (c !== a[i] ? `<span class="d">${c}</span>` : c)).join('');
    const d = D.bitDifference(a, b);
    $('#hash-stat').innerHTML = a === b
      ? `<div><span>النتيجة</span><strong>متطابقتان</strong></div><div><span>السبب</span><strong class="plain-stat">النصان متطابقان تماماً</strong></div>`
      : `<div><span>خانات تغيّرت</span><strong>${d.chars} من ${d.totalChars}</strong></div>
         <div><span>بتات تغيّرت</span><strong>${d.bits} من ${d.totalBits}</strong></div>
         <div><span>نسبة التغيّر</span><strong>${Math.round((d.bits / d.totalBits) * 100)}٪</strong></div>`;
  }
  $('#hash-a').addEventListener('input', renderHashLab);
  $('#hash-b').addEventListener('input', renderHashLab);

  let aesFirst = null;
  $('#aes-run').addEventListener('click', async () => {
    const msg = $('#aes-msg').value, pw = $('#aes-pw').value;
    if (!pw) { toast('اكتب كلمة سر للتجربة'); return; }
    const btn = $('#aes-run'); btn.classList.add('is-busy');
    try {
      const [x, y] = await Promise.all([D.encryptText(msg, { password: pw }), D.encryptText(msg, { password: pw })]);
      aesFirst = x;
      $('#aes-1').textContent = x; $('#aes-2').textContent = y;
      $('#aes-out').hidden = false; $('#aes-tamper-out').hidden = true;
    } finally { btn.classList.remove('is-busy'); }
  });
  $('#aes-tamper').addEventListener('click', async () => {
    if (!aesFirst) return;
    const bytes = D.fromBase64(aesFirst.slice(D.TEXT_PREFIX.length));
    const pos = bytes.length - 20;
    bytes[pos] ^= 0x01;
    const tampered = D.TEXT_PREFIX + D.toBase64(bytes);
    const out = $('#aes-tamper-out');
    try {
      await D.decryptText(tampered, { password: $('#aes-pw').value });
      showMatch(out, true, 'فُك التشفير');
    } catch (err) {
      showMatch(out, false, `رُفض فك التشفير — <span>غيّرنا بتاً واحداً في البايت رقم ${pos}، فاكتشف وسم المصادقة (GCM Tag) العبث ورفض الملف كله.</span>`);
    }
  });

  function renderPw() {
    const s = D.passwordStrength($('#pw-lab').value);
    $('#pw-time').textContent = s.time;
    $('#pw-label').textContent = s.level ? s.label : '—';
    $('#pw-bits').textContent = s.bits + ' bit';
    $('#pw-lab-meter').dataset.level = s.level;
  }
  $('#pw-lab').addEventListener('input', renderPw);

  /* ---------- البداية ---------- */
  route();
  renderCrypt();
  renderCaesar();
  renderHashLab();
  renderPw();
})();
