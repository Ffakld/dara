/* درع — منطق الفحص والتشفير. يعمل بالكامل داخل المتصفح (Web Crypto API). */
(function (root) {
  'use strict';

  const enc = new TextEncoder();
  const dec = new TextDecoder('utf-8', { fatal: true });
  const MAGIC = enc.encode('DARA');
  const VERSION = 2;
  const ALG_AES_GCM = 1;
  const KDF_KEYFILE = 0;
  const KDF_PASSWORD = 1;
  const HEADER = 44;
  const ITERATIONS = 600000;
  const MAX_SIZE = 50 * 1024 * 1024;
  const TEXT_PREFIX = 'DARA:';

  /* ---------- أدوات عامة ---------- */

  function toHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }
  function fromHex(hex) {
    return Uint8Array.from(hex.match(/../g) || [], (h) => parseInt(h, 16));
  }
  function toBase64(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(s);
  }
  function fromBase64(text) {
    const bin = atob(text);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function formatSize(n) {
    if (n < 1024) return n + ' بايت';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' ك.ب';
    return (n / 1024 / 1024).toFixed(2) + ' م.ب';
  }

  /* ---------- البصمة الرقمية ---------- */

  async function sha256(data) {
    const buf = typeof data === 'string' ? enc.encode(data) : data;
    return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', buf)));
  }

  function normalizeHash(value) {
    const hash = String(value || '').replace(/\s+/g, '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(hash)) throw new Error('البصمة غير صحيحة: يجب أن تكون 64 خانة من 0–9 و a–f.');
    return hash;
  }

  function bitDifference(hexA, hexB) {
    const a = fromHex(hexA), b = fromHex(hexB);
    let bits = 0;
    for (let i = 0; i < a.length; i++) {
      let x = a[i] ^ b[i];
      while (x) { bits += x & 1; x >>= 1; }
    }
    let chars = 0;
    for (let i = 0; i < hexA.length; i++) if (hexA[i] !== hexB[i]) chars++;
    return { bits, totalBits: a.length * 8, chars, totalChars: hexA.length };
  }

  /* ---------- فحص نوع الملف ---------- */

  const SIGNATURES = [
    { label: 'صورة PNG', kind: 'image', ext: ['png'], test: (b) => starts(b, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]) },
    { label: 'صورة JPEG', kind: 'image', ext: ['jpg', 'jpeg', 'jpe', 'jfif'], test: (b) => starts(b, [0xff, 0xd8, 0xff]) },
    { label: 'صورة GIF', kind: 'image', ext: ['gif'], test: (b) => starts(b, [0x47, 0x49, 0x46, 0x38]) },
    { label: 'صورة WebP', kind: 'image', ext: ['webp'], test: (b) => starts(b, [0x52, 0x49, 0x46, 0x46]) && starts(b, [0x57, 0x45, 0x42, 0x50], 8) },
    { label: 'صورة BMP', kind: 'image', ext: ['bmp'], test: (b) => starts(b, [0x42, 0x4d]) && b.length > 26 },
    { label: 'مستند PDF', kind: 'document', ext: ['pdf'], test: (b) => starts(b, [0x25, 0x50, 0x44, 0x46, 0x2d]) },
    { label: 'ملف مضغوط ZIP (ويشمل ملفات Office)', kind: 'archive', ext: ['zip', 'docx', 'xlsx', 'pptx', 'odt', 'ods', 'odp', 'epub', 'jar', 'apk'], test: (b) => starts(b, [0x50, 0x4b, 0x03, 0x04]) || starts(b, [0x50, 0x4b, 0x05, 0x06]) },
    { label: 'ملف مضغوط RAR', kind: 'archive', ext: ['rar'], test: (b) => starts(b, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07]) },
    { label: 'ملف مضغوط 7z', kind: 'archive', ext: ['7z'], test: (b) => starts(b, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) },
    { label: 'ملف مضغوط GZIP', kind: 'archive', ext: ['gz', 'tgz'], test: (b) => starts(b, [0x1f, 0x8b]) },
    { label: 'ملف صوت MP3', kind: 'media', ext: ['mp3'], test: (b) => starts(b, [0x49, 0x44, 0x33]) || (b[0] === 0xff && (b[1] & 0xe0) === 0xe0) },
    { label: 'ملف فيديو MP4', kind: 'media', ext: ['mp4', 'm4a', 'm4v', 'mov', 'heic', '3gp'], test: (b) => starts(b, [0x66, 0x74, 0x79, 0x70], 4) },
    { label: 'برنامج ويندوز تنفيذي (EXE)', kind: 'executable', ext: ['exe', 'dll', 'scr', 'sys', 'com', 'cpl', 'ocx', 'msi'], test: isPE },
    { label: 'برنامج لينكس تنفيذي (ELF)', kind: 'executable', ext: ['', 'so', 'bin', 'elf', 'run'], test: (b) => starts(b, [0x7f, 0x45, 0x4c, 0x46]) },
    { label: 'ملف مشفّر من درع', kind: 'dara', ext: ['dara'], test: (b) => starts(b, [0x44, 0x41, 0x52, 0x41]) },
  ];

  const RISKY_EXT = ['exe', 'scr', 'bat', 'cmd', 'com', 'pif', 'msi', 'ps1', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'hta', 'jar', 'lnk', 'apk', 'reg', 'dll', 'cpl', 'iso', 'docm', 'xlsm', 'pptm'];

  function starts(b, sig, offset) {
    offset = offset || 0;
    if (b.length < offset + sig.length) return false;
    for (let i = 0; i < sig.length; i++) if (b[offset + i] !== sig[i]) return false;
    return true;
  }
  function isPE(b) {
    if (!starts(b, [0x4d, 0x5a]) || b.length < 64) return false;
    const off = b[0x3c] | (b[0x3d] << 8) | (b[0x3e] << 16) | (b[0x3f] << 24);
    return off >= 64 && off + 4 <= b.length && starts(b, [0x50, 0x45, 0, 0], off);
  }
  function looksLikeText(b) {
    const sample = b.subarray(0, 4096);
    if (sample.length === 0) return false;
    for (const x of sample) if (x === 0) return false;
    try { dec.decode(sample.length < b.length ? sample.subarray(0, lastSafeCut(sample)) : sample); return true; } catch (e) { return false; }
  }
  function lastSafeCut(s) {
    let i = s.length;
    while (i > 0 && i > s.length - 4 && (s[i - 1] & 0xc0) === 0x80) i--;
    if (i > 0 && s[i - 1] >= 0xc0) i--;
    return i;
  }

  function splitName(name) {
    const clean = String(name || '');
    const parts = clean.split('.');
    const ext = parts.length > 1 ? parts.pop().toLowerCase() : '';
    const prev = parts.length > 1 ? parts[parts.length - 1].toLowerCase() : '';
    return { ext, prev };
  }

  /**
   * يحلل الملف ويرجع: النوع الحقيقي، تطابق الامتداد، ومستوى الانتباه مع الأسباب.
   * level: ok | info | warn | danger
   */
  function inspectFile(bytes, name) {
    const { ext, prev } = splitName(name);
    let sig = SIGNATURES.find((s) => s.test(bytes)) || null;
    if (!sig && looksLikeText(bytes)) sig = { label: 'ملف نصي', kind: 'text', ext: ['txt', 'md', 'csv', 'json', 'html', 'htm', 'xml', 'css', 'js', 'py', 'java', 'c', 'cpp', 'log', 'ini', 'bat', 'cmd', 'ps1', 'vbs', 'svg', 'srt', 'mjs', 'ts'] };

    const reasons = [];
    let level = 'ok';
    const raise = (l) => { const order = ['ok', 'info', 'warn', 'danger']; if (order.indexOf(l) > order.indexOf(level)) level = l; };

    if (/[‪-‮⁦-⁩]/.test(name)) {
      raise('danger');
      reasons.push({ level: 'danger', text: 'اسم الملف فيه رمز خفي يقلب اتجاه الكتابة، وهي حيلة معروفة لإخفاء الامتداد الحقيقي.' });
    }

    const match = sig ? sig.ext.includes(ext) : null;

    if (sig && sig.kind === 'executable' && ext && !sig.ext.includes(ext)) {
      raise('danger');
      reasons.push({ level: 'danger', text: `المحتوى برنامج تنفيذي، لكن الامتداد ‎.${ext}‎ يوهم أنه ملف عادي.` });
    } else if (sig && match === false && sig.kind !== 'text') {
      raise('warn');
      reasons.push({ level: 'warn', text: `الامتداد ‎.${ext || 'بدون'}‎ لا يطابق المحتوى الحقيقي (${sig.label}).` });
    }

    if (RISKY_EXT.includes(ext) && prev && /^(pdf|jpg|jpeg|png|doc|docx|txt|mp4|xls|xlsx)$/.test(prev)) {
      raise('danger');
      reasons.push({ level: 'danger', text: `امتداد مزدوج: الاسم يوهم أنه ملف ${prev.toUpperCase()}، وهو في الحقيقة ملف ${ext.toUpperCase()} يشغّل أوامر على جهازك.` });
    } else if (RISKY_EXT.includes(ext)) {
      raise('warn');
      reasons.push({ level: 'warn', text: `امتداد ‎.${ext}‎ يشغّل أوامر على جهازك. لا تفتحه إلا إذا كنت تثق بمصدره.` });
    } else if (sig && sig.kind === 'executable') {
      raise('warn');
      reasons.push({ level: 'warn', text: 'هذا برنامج تنفيذي. لا تشغّله إلا إذا كنت تثق بمصدره.' });
    }

    if (sig && sig.kind === 'archive' && !['docx', 'xlsx', 'pptx', 'odt', 'ods', 'odp', 'epub'].includes(ext)) {
      raise('info');
      reasons.push({ level: 'info', text: 'ملف مضغوط: درع لا يفتح محتواه، افحص الملفات التي بداخله بعد فك الضغط.' });
    }
    if (['docm', 'xlsm', 'pptm'].includes(ext)) {
      reasons.push({ level: 'warn', text: 'ملف Office يحتوي وحدات ماكرو قد تنفّذ أوامر عند فتحه.' });
    }
    if (!sig) {
      raise('info');
      reasons.push({ level: 'info', text: 'لم نتعرّف على نوع المحتوى من بداياته. هذا لا يعني أن الملف خطير.' });
    }
    if (sig && sig.kind === 'dara') {
      reasons.push({ level: 'info', text: 'هذا ملف مشفّر بدرع. افتحه من صفحة التشفير بكلمة السر أو ملف المفتاح.' });
    }
    if (reasons.length === 0) {
      reasons.push({ level: 'ok', text: 'نوع المحتوى يطابق الامتداد، ولا يوجد امتداد خطير أو اسم مخادع.' });
    }

    return { type: sig ? sig.label : 'نوع غير معروف', kind: sig ? sig.kind : 'unknown', ext, match, level, reasons };
  }

  /* ---------- فحص الروابط ---------- */

  const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'rb.gy', 'ow.ly', 'buff.ly', 'shorturl.at', 'tiny.cc', 'rebrand.ly', 's.id', 'v.gd', 'bl.ink', 'lnkd.in', 'qrco.de'];
  const RISKY_TLDS = ['zip', 'mov', 'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'country', 'work', 'support', 'rest', 'fit', 'loan', 'win', 'bid', 'icu', 'cam', 'monster', 'buzz', 'cyou', 'sbs', 'quest', 'live', 'shop'];
  const SECOND_LEVEL = ['com.sa', 'gov.sa', 'edu.sa', 'net.sa', 'org.sa', 'med.sa', 'co.uk', 'org.uk', 'ac.uk', 'com.eg', 'gov.eg', 'co.ae', 'gov.ae', 'com.kw', 'com.qa', 'com.bh', 'com.om', 'com.au', 'co.jp', 'com.br', 'com.tr'];
  const BRANDS = {
    google: ['google.com', 'google.com.sa', 'youtube.com', 'gmail.com'],
    gmail: ['gmail.com', 'google.com'],
    youtube: ['youtube.com', 'youtu.be'],
    apple: ['apple.com', 'icloud.com'],
    icloud: ['icloud.com', 'apple.com'],
    microsoft: ['microsoft.com', 'live.com', 'office.com', 'outlook.com'],
    outlook: ['outlook.com', 'live.com', 'microsoft.com'],
    paypal: ['paypal.com'],
    amazon: ['amazon.com', 'amazon.sa', 'amazon.ae'],
    facebook: ['facebook.com', 'fb.com'],
    instagram: ['instagram.com'],
    whatsapp: ['whatsapp.com', 'wa.me'],
    snapchat: ['snapchat.com'],
    tiktok: ['tiktok.com'],
    netflix: ['netflix.com'],
    linkedin: ['linkedin.com'],
    github: ['github.com'],
    binance: ['binance.com'],
    absher: ['absher.sa'],
    alrajhi: ['alrajhibank.com.sa'],
    alrajhibank: ['alrajhibank.com.sa'],
    alinma: ['alinma.com'],
    stcpay: ['stcpay.com.sa'],
    tawakkalna: ['tawakkalna.sdaia.gov.sa'],
    nafath: ['nafath.sa', 'iam.gov.sa'],
    aramco: ['aramco.com'],
    riyadbank: ['riyadbank.com'],
    noon: ['noon.com'],
  };
  const KEYWORDS = ['login', 'signin', 'sign-in', 'verify', 'verification', 'account', 'update', 'secure', 'banking', 'wallet', 'password', 'confirm', 'otp', 'unlock', 'suspend', 'gift', 'prize', 'free', 'bonus', 'reward', 'claim', 'webscr'];
  const RISKY_DOWNLOADS = ['exe', 'scr', 'bat', 'cmd', 'msi', 'apk', 'ps1', 'vbs', 'js', 'jar', 'hta', 'iso', 'lnk'];

  function levenshtein(a, b) {
    const dp = Array.from({ length: a.length + 1 }, (_, i) => [i]);
    for (let j = 1; j <= b.length; j++) dp[0][j] = j;
    for (let i = 1; i <= a.length; i++) {
      for (let j = 1; j <= b.length; j++) {
        dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      }
    }
    return dp[a.length][b.length];
  }
  function deLeet(s) {
    return s.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/4/g, 'a').replace(/5/g, 's').replace(/7/g, 't').replace(/rn/g, 'm').replace(/vv/g, 'w');
  }
  function registeredDomain(host) {
    const labels = host.split('.');
    const lastTwo = labels.slice(-2).join('.');
    if (labels.length >= 3 && SECOND_LEVEL.includes(lastTwo)) return labels.slice(-3).join('.');
    return lastTwo;
  }

  function checkUrl(input) {
    let raw = String(input || '').trim();
    if (!raw) throw new Error('اكتب الرابط أولاً.');
    let schemeGiven = /^[a-z][a-z0-9+.-]*:/i.test(raw);
    if (!schemeGiven) raw = 'https://' + raw;
    let url;
    try { url = new URL(raw); } catch (e) { throw new Error('هذا ليس رابطاً صحيحاً. مثال: https://example.com'); }

    const checks = [];
    const add = (status, title, detail, weight) => checks.push({ status, title, detail, weight: weight || 0 });
    const host = url.hostname.toLowerCase().replace(/\.$/, '');
    const isIPv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
    const isIP = isIPv4 || host.startsWith('[');
    const reg = isIP ? host : registeredDomain(host);
    const tld = isIP ? '' : host.split('.').pop();
    const sld = isIP ? '' : reg.split('.')[0];

    // 1. البروتوكول
    if (!['http:', 'https:'].includes(url.protocol)) {
      add('bad', 'نوع الرابط غير معتاد', `الرابط يبدأ بـ ${url.protocol} وقد يشغّل أوامر بدل فتح صفحة.`, 3);
    } else if (url.protocol === 'https:') {
      add('ok', schemeGiven ? 'الاتصال مشفّر (HTTPS)' : 'لم تكتب البروتوكول', schemeGiven ? 'البيانات بينك وبين الموقع مشفّرة. هذا لا يعني أن الموقع نفسه موثوق.' : 'افترضنا HTTPS. تأكد من البروتوكول في الرابط الأصلي.');
    } else {
      add('warn', 'الاتصال غير مشفّر (HTTP)', 'أي شخص على نفس الشبكة قد يرى ما تكتبه في هذا الموقع.', 1);
    }

    // 2. عنوان IP بدل اسم
    if (isIP) add('bad', 'الرابط رقم IP بدل اسم موقع', 'المواقع الرسمية تستخدم أسماء، وروابط الأرقام شائعة في الاحتيال.', 2);

    // 3. حروف شبيهة (Punycode)
    if (host.split('.').some((l) => l.startsWith('xn--'))) {
      add('bad', 'حروف شبيهة بالإنجليزية', 'اسم الموقع يحتوي حروفاً من لغات أخرى تشبه الإنجليزية (مثل а الروسية بدل a).', 3);
    }

    // 4. رمز @
    if (url.username || url.password) {
      add('bad', 'رمز @ يخفي الوجهة الحقيقية', `المتصفح سيتجاهل ما قبل @ ويذهب إلى ${host}.`, 3);
    }

    // 5 و 6. انتحال علامة تجارية
    let brandFlag = false;
    if (!isIP) {
      for (const brand of Object.keys(BRANDS)) {
        const official = BRANDS[brand].some((d) => reg === d || host === d || host.endsWith('.' + d));
        if (official) break;
        const looks = sld !== brand && (deLeet(sld) === brand || (brand.length >= 5 && levenshtein(sld, brand) === 1));
        if (looks) {
          add('bad', 'اسم يقلّد موقعاً مشهوراً', `«${reg}» يشبه «${brand}» لكنه ليس الموقع الرسمي.`, 3);
          brandFlag = true; break;
        }
        const asksForLogin = KEYWORDS.some((k) => (url.pathname + url.search).toLowerCase().includes(k));
        const hay = (host.slice(0, host.length - reg.length) + ' ' + (asksForLogin ? url.pathname : '')).toLowerCase();
        const inWrongPlace = new RegExp('(^|[^a-z])' + brand + '([^a-z]|$)').test(hay);
        const glued = sld.includes(brand) && sld !== brand;
        if (inWrongPlace || (glued && /[-\d]/.test(sld))) {
          add('bad', `اسم «${brand}» في المكان الخطأ`, `الموقع الحقيقي هنا هو «${reg}»، وليس ${brand}. هذه حيلة لإيهامك أنك في الموقع الرسمي.`, 2);
          brandFlag = true; break;
        }
        if (glued) {
          add('warn', `الاسم يحتوي «${brand}»`, `الموقع «${reg}» ليس الموقع الرسمي لـ ${brand}. تأكد أنه الموقع الذي تقصده.`, 1);
          brandFlag = true; break;
        }
      }
    }

    // 7. نطاق منخفض الثقة
    if (RISKY_TLDS.includes(tld)) add('warn', `نهاية النطاق ‎.${tld}‎ منخفضة الثقة`, 'هذا النوع من النطاقات رخيص ومنتشر في رسائل الاحتيال.', 1);

    // 8. روابط مختصرة
    if (SHORTENERS.includes(host) || SHORTENERS.includes(reg)) add('warn', 'رابط مختصر', 'الرابط المختصر يخفي الصفحة الحقيقية التي سيأخذك لها.', 1);

    // 9. نطاقات فرعية كثيرة
    const extraLabels = isIP ? 0 : host.split('.').length - reg.split('.').length;
    if (extraLabels >= 3) add('warn', 'نطاقات فرعية كثيرة', `قبل اسم الموقع الحقيقي «${reg}» توجد ${extraLabels} أجزاء، وقد تكون لإرباكك.`, 1);

    // 10. شرطات أو طول اسم النطاق
    if (!isIP && ((sld.match(/-/g) || []).length >= 2 || sld.length > 25)) add('warn', 'اسم نطاق طويل أو مليء بالشرطات', 'المواقع المزيفة تركّب كلمات مثل secure-login-update لتبدو رسمية.', 1);

    // 11. كلمات حساسة
    const text = (host + url.pathname + url.search).toLowerCase();
    const found = KEYWORDS.filter((k) => text.includes(k));
    if (found.length) add('warn', 'كلمات تستعجلك أو تطلب بياناتك', `يحتوي على: ${found.slice(0, 4).join('، ')}. كن حذراً إذا طلب منك الدخول أو الدفع.`, found.length >= 2 ? 2 : 1);

    // 12. تنزيل ملف خطير
    const fileExt = (url.pathname.split('/').pop().split('.').length > 1) ? url.pathname.split('.').pop().toLowerCase() : '';
    if (RISKY_DOWNLOADS.includes(fileExt)) add('bad', 'الرابط ينزّل ملفاً تنفيذياً', `ينتهي بـ ‎.${fileExt}‎ وقد يثبّت برنامجاً على جهازك.`, 2);

    // 13. منفذ غير معتاد
    if (url.port && !['80', '443'].includes(url.port)) add('warn', `منفذ غير معتاد (${url.port})`, 'المواقع العادية لا تحتاج رقم منفذ في الرابط.', 1);

    // 14. طول وترميز
    if (raw.length > 120) add('warn', 'رابط طويل جداً', `طوله ${raw.length} حرفاً، والطول الزائد يُستخدم لإخفاء الجزء المهم.`, 1);
    if ((raw.match(/%[0-9a-f]{2}/gi) || []).length > 6) add('warn', 'رموز مشفّرة كثيرة', 'أجزاء من الرابط مكتوبة بترميز % لإخفاء معناها.', 1);

    if (!brandFlag && !isIP && checks.every((c) => c.status === 'ok')) {
      add('ok', 'اسم الموقع لا يقلّد مواقع مشهورة', `الموقع الحقيقي هو «${reg}». تأكد أنه الموقع الذي تقصده.`);
    }

    const score = checks.reduce((s, c) => s + c.weight, 0);
    const hasBad = checks.some((c) => c.status === 'bad');
    const verdict = hasBad || score >= 3 ? 'bad' : score >= 1 ? 'warn' : 'ok';
    return { href: url.href, host, domain: reg, protocol: url.protocol, checks, score, verdict };
  }

  /* ---------- التشفير ---------- */

  function validateSize(size) {
    if (size > MAX_SIZE) throw new Error('الملف أكبر من 50 ميجابايت، اختر ملفاً أصغر.');
  }

  async function deriveKey(password, salt, iterations) {
    const material = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  async function generateKey() {
    return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  }
  async function exportKey(key) {
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', key));
    return JSON.stringify({ format: 'DARA-KEY', version: 2, algorithm: 'AES-256-GCM', key: toHex(raw) }, null, 2);
  }
  async function importKey(text) {
    let parsed;
    try { parsed = JSON.parse(text); } catch (e) { throw new Error('ملف المفتاح غير صالح.'); }
    if (!parsed || parsed.format !== 'DARA-KEY' || parsed.algorithm !== 'AES-256-GCM' || !/^[0-9a-fA-F]{64}$/.test(parsed.key || '')) {
      throw new Error('هذا ليس ملف مفتاح من درع.');
    }
    return crypto.subtle.importKey('raw', fromHex(parsed.key.toLowerCase()), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  }

  function safeName(value) {
    const name = String(value || 'file').split(/[\\/]/).pop()
      .replace(/[\u0000-\u001f\u007f<>:"|?*‪-‮⁦-⁩]/g, '_').slice(0, 160).replace(/[. ]+$/g, '');
    return name && name !== '.' && name !== '..' ? name : 'file';
  }

  /**
   * secret: { password: string } أو { key: CryptoKey }
   * meta: { name, type }
   */
  async function encryptBytes(data, meta, secret) {
    validateSize(data.byteLength);
    const usePassword = typeof secret.password === 'string';
    if (usePassword && secret.password.length === 0) throw new Error('اكتب كلمة السر.');
    const header = new Uint8Array(HEADER);
    const view = new DataView(header.buffer);
    header.set(MAGIC);
    header[4] = VERSION;
    header[5] = ALG_AES_GCM;
    header[6] = usePassword ? KDF_PASSWORD : KDF_KEYFILE;
    const salt = usePassword ? crypto.getRandomValues(new Uint8Array(16)) : new Uint8Array(16);
    header.set(salt, 8);
    view.setUint32(24, usePassword ? ITERATIONS : 0, false);
    header.set(crypto.getRandomValues(new Uint8Array(12)), 28);
    const metaBytes = enc.encode(JSON.stringify({ name: safeName(meta.name), type: String(meta.type || '').slice(0, 100), size: data.byteLength }));
    view.setUint32(40, metaBytes.length, false);

    const aad = new Uint8Array(HEADER + metaBytes.length);
    aad.set(header);
    aad.set(metaBytes, HEADER);
    const key = usePassword ? await deriveKey(secret.password, salt, ITERATIONS) : secret.key;
    const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: header.slice(28, 40), additionalData: aad, tagLength: 128 }, key, data));
    const out = new Uint8Array(aad.length + cipher.length);
    out.set(aad);
    out.set(cipher, aad.length);
    return out;
  }

  /** يقرأ الترويسة فقط ليعرف هل الملف يحتاج كلمة سر أو ملف مفتاح. */
  function readHeader(bytes) {
    if (bytes.length < HEADER + 16 || !starts(bytes, Array.from(MAGIC))) throw new Error('هذا ليس ملفاً مشفّراً بدرع.');
    if (bytes[4] !== VERSION || bytes[5] !== ALG_AES_GCM || bytes[7] !== 0 || (bytes[6] !== KDF_KEYFILE && bytes[6] !== KDF_PASSWORD)) {
      throw new Error('إصدار التشفير غير مدعوم.');
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const metaLen = view.getUint32(40, false);
    if (metaLen < 2 || metaLen > 4096 || HEADER + metaLen + 16 > bytes.length) throw new Error('بنية الملف المشفّر تالفة.');
    const iterations = view.getUint32(24, false);
    if (bytes[6] === KDF_PASSWORD && (iterations < 100000 || iterations > 5000000)) throw new Error('بنية الملف المشفّر تالفة.');
    return { mode: bytes[6] === KDF_PASSWORD ? 'password' : 'keyfile', iterations, metaLen };
  }

  async function decryptBytes(bytes, secret) {
    bytes = new Uint8Array(bytes);
    validateSize(bytes.byteLength - 8192);
    const info = readHeader(bytes);
    const offset = HEADER + info.metaLen;
    let key;
    if (info.mode === 'password') {
      if (typeof secret.password !== 'string' || !secret.password) throw new Error('هذا الملف مقفل بكلمة سر، اكتبها.');
      key = await deriveKey(secret.password, bytes.slice(8, 24), info.iterations);
    } else {
      if (!secret.key) throw new Error('هذا الملف مقفل بملف مفتاح، اختره.');
      key = secret.key;
    }
    let plain;
    try {
      plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(28, 40), additionalData: bytes.slice(0, offset), tagLength: 128 }, key, bytes.slice(offset)));
    } catch (e) {
      throw new Error(info.mode === 'password' ? 'كلمة السر غير صحيحة، أو أن الملف تعرّض للتعديل.' : 'ملف المفتاح غير مطابق، أو أن الملف تعرّض للتعديل.');
    }
    let meta;
    try { meta = JSON.parse(dec.decode(bytes.slice(HEADER, offset))); } catch (e) { throw new Error('بيانات الملف الوصفية تالفة.'); }
    if (!meta || meta.size !== plain.byteLength || typeof meta.name !== 'string') throw new Error('بيانات الملف الوصفية غير مطابقة.');
    return { data: plain, name: safeName(meta.name), type: typeof meta.type === 'string' ? meta.type : '', mode: info.mode };
  }

  async function encryptText(text, secret) {
    const data = enc.encode(text);
    return TEXT_PREFIX + toBase64(await encryptBytes(data, { name: 'text', type: 'text/plain' }, secret));
  }
  async function decryptText(cipherText, secret) {
    const clean = String(cipherText || '').replace(/\s+/g, '');
    if (!clean.startsWith(TEXT_PREFIX)) throw new Error('النص المشفّر يجب أن يبدأ بـ DARA:');
    let bytes;
    try { bytes = fromBase64(clean.slice(TEXT_PREFIX.length)); } catch (e) { throw new Error('النص المشفّر ناقص أو فيه أحرف غير صحيحة.'); }
    const result = await decryptBytes(bytes, secret);
    return dec.decode(result.data);
  }
  function textMode(cipherText) {
    const clean = String(cipherText || '').replace(/\s+/g, '');
    try { return readHeader(fromBase64(clean.slice(TEXT_PREFIX.length))).mode; } catch (e) { return null; }
  }

  /* ---------- المختبر ---------- */

  const AR = 'ابتثجحخدذرزسشصضطظعغفقكلمنهوي';
  const AR_NORMAL = { 'أ': 'ا', 'إ': 'ا', 'آ': 'ا', 'ى': 'ي', 'ة': 'ه', 'ؤ': 'و', 'ئ': 'ي' };
  function caesar(text, shift) {
    const mod = (n, m) => ((n % m) + m) % m;
    return Array.from(String(text), (ch) => {
      const c = AR_NORMAL[ch] || ch;
      let i = AR.indexOf(c);
      if (i >= 0) return AR[mod(i + shift, AR.length)];
      const code = c.charCodeAt(0);
      if (code >= 65 && code <= 90) return String.fromCharCode(65 + mod(code - 65 + shift, 26));
      if (code >= 97 && code <= 122) return String.fromCharCode(97 + mod(code - 97 + shift, 26));
      return ch;
    }).join('');
  }

  const COMMON = ['123456', '12345678', '123456789', 'password', 'qwerty', '111111', '000000', 'abc123', '1234567890', 'password1', 'iloveyou', 'admin', 'welcome', 'qwerty123', '1q2w3e4r', '123123', '654321', '112233', 'aa123456', 'P@ssw0rd'];
  function passwordStrength(pw) {
    pw = String(pw || '');
    if (!pw) return { bits: 0, level: 0, label: 'اكتب كلمة سر', time: '—' };
    let pool = 0;
    if (/[a-z]/.test(pw)) pool += 26;
    if (/[A-Z]/.test(pw)) pool += 26;
    if (/[0-9]/.test(pw)) pool += 10;
    if (/[؀-ۿ]/.test(pw)) pool += 36;
    if (/[^a-zA-Z0-9؀-ۿ]/.test(pw)) pool += 33;
    let bits = Array.from(pw).length * Math.log2(Math.max(pool, 2));
    if (/^(.)\1+$/.test(pw) || /^(0123|1234|2345|abcd|qwer)/i.test(pw)) bits = Math.min(bits, 12);
    if (COMMON.some((c) => c.toLowerCase() === pw.toLowerCase())) bits = 4;
    const seconds = Math.pow(2, bits) / 2 / 1e10;
    const level = bits < 36 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
    const label = ['', 'ضعيفة جداً', 'متوسطة', 'قوية', 'قوية جداً'][level];
    return { bits: Math.round(bits), level, label, time: humanTime(seconds) };
  }
  function humanTime(s) {
    if (s < 1) return 'أقل من ثانية';
    if (s < 60) return Math.round(s) + ' ثانية';
    if (s < 3600) return Math.round(s / 60) + ' دقيقة';
    if (s < 86400) return Math.round(s / 3600) + ' ساعة';
    if (s < 31557600) return Math.round(s / 86400) + ' يوم';
    const y = s / 31557600;
    if (y < 1000) return Math.round(y) + ' سنة';
    if (y < 1e6) return Math.round(y / 1000) + ' ألف سنة';
    if (y < 1e9) return Math.round(y / 1e6) + ' مليون سنة';
    return 'أكثر من مليار سنة';
  }

  root.Dara = {
    MAX_SIZE, ITERATIONS, TEXT_PREFIX,
    toHex, fromHex, toBase64, fromBase64, formatSize,
    sha256, normalizeHash, bitDifference,
    inspectFile, checkUrl, levenshtein,
    generateKey, exportKey, importKey, safeName,
    encryptBytes, decryptBytes, readHeader, encryptText, decryptText, textMode,
    caesar, passwordStrength,
  };
})(typeof window !== 'undefined' ? window : globalThis);
