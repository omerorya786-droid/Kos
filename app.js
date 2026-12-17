(function(){
  "use strict";
  const K={LANG:"orya_lang",THEME:"orya_theme",MOTION:"orya_motion",MASK:"orya_mask",AUTO:"orya_auto",HIST:"orya_hist",COL:"orya_col"};
  const I18N={
    en:{dir:"ltr",b:"EN",sub:"CYBER EMERALD 2026",st:"Local Heuristic Engine",hn:"Honesty Notice: Checks run locally in your browser using structural URL patterns. They do not replace external threat-intelligence or WHOIS services.",nav:{dashboard:"Dashboard",scanner:"URL Scanner",history:"Scan History",reports:"Reports",threatCenter:"Threat Center",settings:"Settings",help:"Help Center",about:"About ORYA",contact:"Contact"},sec:{lang:"LANGUAGE",sup:"SUPPORT"},risk:{safe:"Low Risk",suspicious:"Suspicious",danger:"High Risk"},no:"No scan records yet."},
    fa:{dir:"rtl",b:"دری/فارسی",sub:"سایبر سبز ۲۰۲۶",st:"موتور تحلیل محلی",hn:"شفافیت امنیتی: بررسی‌ها به‌صورت محلی روی ساختار نشانی انجام می‌شوند و جایگزین سرویس‌های رسمی Threat Intelligence یا WHOIS نیستند.",nav:{dashboard:"داشبورد",scanner:"اسکنر نشانی",history:"تاریخچه اسکن",reports:"گزارش‌ها",threatCenter:"مرکز تهدیدات",settings:"تنظیمات",help:"مرکز راهنما",about:"درباره ORYA",contact:"تماس و بازخورد"},sec:{lang:"زبان رابط",sup:"پشتیبانی"},risk:{safe:"ریسک پایین",suspicious:"مشکوک",danger:"پرخطر"},no:"هنوز اسکن ثبت نشده است."},
    ps:{dir:"rtl",b:"پښتو",sub:"سایبر زرغون ۲۰۲۶",st:"محلي تحلیل انجن",hn:"امنیتي روڼتیا: کتنې په محلي توګه د لینک پر جوړښت ترسره کېږي او د رسمي Threat Intelligence یا WHOIS ځای نه نیسي.",nav:{dashboard:"ډشبورډ",scanner:"د لینک سکینر",history:"تاریخچه",reports:"راپورونه",threatCenter:"د ګواښونو مرکز",settings:"تنظیمات",help:"لارښود",about:"د ORYA په اړه",contact:"اړیکه"},sec:{lang:"ژبه",sup:"ملاتړ"},risk:{safe:"ټیټ خطر",suspicious:"مشکوک",danger:"لوړ خطر"},no:"تر اوسه هیڅ سکین نشته."}
  };
  const TIPS={
    en:["Check the root domain carefully before entering credentials.","Never trust urgent login links from unexpected messages.","Use a unique strong password for every account.","Inspect QR code URLs before opening them."],
    fa:["پیش از وارد کردن رمز عبور، دامنه اصلی را دقیق بررسی کنید.","به لینک‌های ورود فوری در پیام‌های ناشناس اعتماد نکنید.","برای هر حساب کاربری از یک رمز عبور قوی و یکتا استفاده کنید.","پیش از باز کردن لینک کدهای QR، آدرس آن را بررسی کنید."],
    ps:["د پټنوم لیکلو دمخه اصلي ډومین دقیق وګورئ.","په ناڅاپي پیغامونو کې پر عاجلو لینکونو باور مه کوئ.","د هر حساب لپاره ځانګړی او قوي پټنوم وکاروئ.","د QR کوډ لینک له پرانیستلو مخکې وپلټئ."]
  };
  const getLang=()=>I18N[localStorage.getItem(K.LANG)]?localStorage.getItem(K.LANG):"en";
  const toast=(m)=>{let t=document.getElementById("oryaToast");if(!t){t=document.createElement("div");t.id="oryaToast";t.className="toast";document.body.appendChild(t);}t.textContent=m;t.classList.add("show");clearTimeout(t._t);t._t=setTimeout(()=>t.classList.remove("show"),2400);};
  const applyLang=(l)=>{const p=I18N[l]||I18N.en;document.documentElement.lang=l;document.documentElement.dir=p.dir;const g=id=>document.getElementById(id);if(g("langBadge"))g("langBadge").textContent=p.b;if(g("sideLang"))g("sideLang").value=l;if(g("setLang"))g("setLang").value=l;document.querySelectorAll("[data-i18n]").forEach(e=>{const v=e.getAttribute("data-i18n").split(".").reduce((a,c)=>a&&a[c],p);if(typeof v==="string")e.textContent=v;});document.dispatchEvent(new CustomEvent("orya:langchange",{detail:{lang:l,pack:p}}));};
  const setLang=(l)=>{localStorage.setItem(K.LANG,I18N[l]?l:"en");applyLang(getLang());};
  const applyPrefs=()=>{document.body.classList.toggle("theme-ice",localStorage.getItem(K.THEME)==="ice");document.body.classList.toggle("reduced-motion",localStorage.getItem(K.MOTION)==="reduced");};
  const getHist=()=>{try{return JSON.parse(localStorage.getItem(K.HIST)||"[]");}catch{return [];}};
  const saveHist=(a)=>localStorage.setItem(K.HIST,JSON.stringify(a.slice(0,250)));
  const addRec=(r)=>{if(localStorage.getItem(K.AUTO)==="false")return;const a=getHist();a.unshift(r);saveHist(a);};
  const delRec=(id)=>saveHist(getHist().filter(x=>x.id!==id));
  const clearHist=()=>localStorage.removeItem(K.HIST);
  const maskUrl=(u)=>{if(localStorage.getItem(K.MASK)!=="true")return u;try{const x=new URL(u);return x.protocol+"//"+x.hostname+"/***";}catch{return u.slice(0,16)+"***";}};
  const valUrl=(raw)=>{let s=(raw||"").trim();if(!s)return{valid:false};if(!/^[a-z]+:\/\//i.test(s))s="https://"+s;try{const p=new URL(s);if(!["http:","https:"].includes(p.protocol)||!p.hostname.includes("."))return{valid:false};return{valid:true,url:p.toString(),p};}catch{return{valid:false};}};
  const analyze=(raw)=>{
    const v=valUrl(raw);if(!v.valid)return{valid:false};
    const {url,p}=v,h=p.hostname.toLowerCase(),low=url.toLowerCase(),f=[];let sc=92;
    if(p.protocol!=="https:"){sc-=22;f.push({l:"suspicious",t:"Uses plain HTTP instead of HTTPS."});}else f.push({l:"safe",t:"Uses HTTPS scheme (local check does not verify certificate validity)."});
    if(/^\d{1,3}(\.\d{1,3}){3}$/.test(h)){sc-=28;f.push({l:"danger",t:"Hostname is a raw IPv4 address."});}
    if(h.includes("xn--")||/[^\x00-\x7F]/.test(h)){sc-=20;f.push({l:"suspicious",t:"Punycode / internationalized domain detected."});}
    if(p.username||p.password||low.includes("@")){sc-=24;f.push({l:"danger",t:"Contains '@' syntax which may obscure the destination."});}
    if(h.split(".").length>=4){sc-=12;f.push({l:"suspicious",t:"Deep subdomain structure detected."});}
    if(url.length>110){sc-=10;f.push({l:"suspicious",t:"Unusually long URL string."});}
    const kw=["login","verify","update","secure","account","wallet","bonus"].filter(k=>low.includes(k));
    if(kw.length>=2){sc-=16;f.push({l:"suspicious",t:"Multiple lure keywords: "+kw.join(", ")});}
    const red=["url=","redirect=","next=","target=","goto="].some(k=>low.includes(k));
    if(red){sc-=12;f.push({l:"suspicious",t:"Contains redirect-style query parameter."});}
    if([".zip",".mov",".tk",".ml",".ga",".cf",".gq",".top",".xyz"].some(t=>h.endsWith(t))){sc-=15;f.push({l:"suspicious",t:"Uses a frequently abused or disposable TLD."});}
    sc=Math.max(0,Math.min(100,sc));
    return{valid:true,id:"s_"+Date.now()+"_"+Math.random().toString(36).slice(2,6),url,hostname:h,protocol:p.protocol.replace(":",""),path:p.pathname+p.search,score:sc,riskLevel:sc<45?"danger":sc<78?"suspicious":"safe",hasRedirectHint:red,findings:f,scannedAt:new Date().toISOString()};
  };
  const expCsv=()=>{const a=getHist();if(!a.length)return toast("No data to export.");const rows=["ID,URL,Hostname,Score,Risk,Date"].concat(a.map(r=>`${r.id},"${r.url.replace(/"/g,'""')}",${r.hostname},${r.score},${r.riskLevel},${r.scannedAt}`)).join("\n");const u=URL.createObjectURL(new Blob([rows],{type:"text/csv"}));const el=document.createElement("a");el.href=u;el.download="orya-report.csv";el.click();URL.revokeObjectURL(u);};
  const expJson=()=>{const a=getHist();if(!a.length)return toast("No data to export.");const u=URL.createObjectURL(new Blob([JSON.stringify(a,null,2)],{type:"application/json"}));const el=document.createElement("a");el.href=u;el.download="orya-backup.json";el.click();URL.revokeObjectURL(u);};
  const genPwd=(len=16)=>{const c="ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*_-";const a=new Uint32Array(len);crypto.getRandomValues(a);return Array.from(a,x=>c[x%c.length]).join("");};
  const build=(active,tKey)=>{
    const l=getLang(),p=I18N[l],col=localStorage.getItem(K.COL)==="true";
    const items=[["dashboard","index.html","◈"],["scanner","scanner.html","⌖"],["history","history.html","◷"],["reports","reports.html","◫"],["threatCenter","index.html#threat","⛨"],["settings","settings.html","⚙"]];
    const sh=document.createElement("div");sh.className="app-shell"+(col?" sidebar-collapsed":"");
    sh.innerHTML=`<div class="ice-backdrop"><div class="ice-aurora a1"></div><div class="ice-aurora a2"></div></div><div class="sidebar-backdrop" id="sBack"></div>
    <aside class="sidebar"><div><div class="sidebar-top"><a href="index.html" class="brand-link"><div class="brand-logo-wrap"><svg width="22" height="22" viewBox="0 0 32 32" fill="none"><polygon points="16,2 28,9 28,23 16,30 4,23 4,9" stroke="#6ee7b7" stroke-width="2.2" fill="rgba(16,185,129,.2)"/><circle cx="16" cy="16" r="3" fill="#fff"/></svg></div><div class="brand-text"><span class="brand-name">ORYA SCANNER</span><span class="brand-sub" data-i18n="sub">${p.sub}</span></div></a><button class="icon-btn collapse-btn-desktop" id="colBtn" title="Toggle">⇄</button></div>
    <ul class="nav-list">${items.map(i=>`<li><a href="${i[1]}" class="nav-item-link ${active===i[0]?"active":""}"><span class="nav-icon">${i[2]}</span><span class="nav-label" data-i18n="nav.${i[0]}">${p.nav[i[0]]}</span></a></li>`).join("")}</ul></div>
    <div class="sidebar-bottom"><div class="sidebar-box"><div class="sidebar-section-header"><span class="sidebar-section-title" data-i18n="sec.lang">${p.sec.lang}</span><span class="lang-current-badge" id="langBadge">${p.b}</span></div><select id="sideLang" class="lang-select"><option value="en">English</option><option value="fa">فارسی دری</option><option value="ps">پښتو</option></select></div>
    <div class="sidebar-box"><div class="sidebar-section-header"><span class="sidebar-section-title" data-i18n="sec.sup">${p.sec.sup}</span></div><div class="support-links"><a href="help.html" class="support-link"><span>?</span><span class="support-link-text" data-i18n="nav.help">${p.nav.help}</span></a><a href="about.html" class="support-link"><span>✦</span><span class="support-link-text" data-i18n="nav.about">${p.nav.about}</span></a><a href="about.html#contact" class="support-link"><span>✉</span><span class="support-link-text" data-i18n="nav.contact">${p.nav.contact}</span></a></div></div></div></aside>
    <div class="main-area"><header class="topbar"><div class="topbar-left"><button class="icon-btn mobile-menu-btn" id="mobBtn">☰</button><div class="page-title-wrap"><h1 data-i18n="${tKey}">ORYA</h1><p class="page-subtitle" data-i18n="sub">${p.sub}</p></div></div><div class="topbar-actions"><span class="status-pill"><span class="status-dot"></span><span data-i18n="st">${p.st}</span></span><a href="scanner.html" class="btn btn-primary btn-sm" data-i18n="nav.scanner">${p.nav.scanner}</a></div></header><main class="page-container" id="mainC"></main></div>`;
    document.body.prepend(sh);
    document.getElementById("colBtn")?.addEventListener("click",()=>{const n=!sh.classList.contains("sidebar-collapsed");sh.classList.toggle("sidebar-collapsed",n);localStorage.setItem(K.COL,String(n));});
    document.getElementById("mobBtn")?.addEventListener("click",()=>{sh.classList.add("mobile-open");document.getElementById("sBack").classList.add("open");});
    document.getElementById("sBack")?.addEventListener("click",()=>{sh.classList.remove("mobile-open");document.getElementById("sBack").classList.remove("open");});
    document.getElementById("sideLang").addEventListener("change",e=>{setLang(e.target.value);toast("Language updated");});
    applyPrefs();applyLang(l);
    return document.getElementById("mainC");
  };
  if("serviceWorker"in navigator)window.addEventListener("load",()=>navigator.serviceWorker.register("./sw.js").catch(()=>{}));
  window.ORYA={K,I18N,TIPS,getLang,setLang,applyPrefs,toast,getHist,addRec,delRec,clearHist,maskUrl,valUrl,analyze,expCsv,expJson,genPwd,build};
})();
if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("./sw.js").catch(() => {});
  });
}

const ORYA_THEME_FONTS = {
  "theme-emerald-black": { font: "'Vazirmatn', system-ui, sans-serif", color: "#34d399" },
  "theme-red-black": { font: "'Cairo', 'Vazirmatn', sans-serif", color: "#f87171" },
  "theme-blue-black": { font: "'Rubik', 'Vazirmatn', sans-serif", color: "#60a5fa" }
};

const ORYA_FONT_OPTIONS = [
  { label: "وزیرمتن (Vazirmatn — سبز زمردی)", value: "'Vazirmatn', system-ui, sans-serif", color: "#34d399" },
  { label: "کایرو (Cairo — سرخ گرم)", value: "'Cairo', 'Vazirmatn', sans-serif", color: "#f87171" },
  { label: "روبیک (Rubik — آبی سایبری)", value: "'Rubik', 'Vazirmatn', sans-serif", color: "#60a5fa" },
  { label: "سیستم استاندارد (System Sans)", value: "system-ui, -apple-system, sans-serif", color: "#fbbf24" }
];

const ORYA_ABOUT_TRANSLATIONS = {
  fa: {
    aboutTitle: "درباره ORYA SCANNER PRO 2026",
    aboutSubtitle: "ابزار تحلیل محلی ساختار URL، بررسی ریسک و تولید رمز عبور امن",
    aboutCreatorLabel: "سازنده و تیم:",
    aboutCreatorValue: "Abdulbayes Orya — تیم ORYA",
    aboutEngineTitle: "موتور تحلیل محلی",
    aboutEngineDesc: "تمام بررسی‌ها به صورت محلی در مرورگر شما انجام می‌شود و هیچ داده‌ای به سرور خارجی ارسال نمی‌گردد.",
    aboutPrivacyTitle: "حریم خصوصی و امنیت",
    aboutPrivacyDesc: "تاریخچه اسکن‌ها و تنظیمات فقط در حافظه محلی مرورگر (localStorage) نگهداری می‌شوند."
  },
  ps: {
    aboutTitle: "د ORYA SCANNER PRO 2026 په اړه",
    aboutSubtitle: "د URL جوړښت محلي تحلیل، د خطر ارزونه او د خوندي پټنوم جوړوونکی",
    aboutCreatorLabel: "جوړوونکی او ټیم:",
    aboutCreatorValue: "Abdulbayes Orya — د ORYA ټیم",
    aboutEngineTitle: "د محلي تحلیل انجن",
    aboutEngineDesc: "ټولې څېړنې ستاسو په براوزر کې په محلي ډول ترسره کېږي او هېڅ معلومات بهرني سرور ته نه لېږل کېږي.",
    aboutPrivacyTitle: "محرمیت او امنیت",
    aboutPrivacyDesc: "د سکن تاریخچه او تنظیمات یوازې د براوزر په محلي حافظه کې ساتل کېږي."
  },
  en: {
    aboutTitle: "About ORYA SCANNER PRO 2026",
    aboutSubtitle: "Local URL heuristic analyzer, risk checker, and secure password generator",
    aboutCreatorLabel: "Creator & Team:",
    aboutCreatorValue: "Abdulbayes Orya — ORYA Team",
    aboutEngineTitle: "Local Analysis Engine",
    aboutEngineDesc: "All checks run locally inside your browser without sending data to external servers.",
    aboutPrivacyTitle: "Privacy & Security",
    aboutPrivacyDesc: "Scan history and preferences stay stored locally in your browser."
  }
};

function applyOryaFont(fontValue, accentColor) {
  document.documentElement.style.setProperty("--font-active", fontValue);
  if (accentColor) {
    document.documentElement.style.setProperty(
      "--font-color-grad",
      `linear-gradient(90deg, #ffffff, ${accentColor}, #38bdf8)`
    );
    const iconEl = document.getElementById("oryaSidebarFontIcon");
    if (iconEl) iconEl.style.color = accentColor;
    localStorage.setItem("orya_font_color", accentColor);
  }
  localStorage.setItem("orya_font_family", fontValue);
}

function applyOryaTheme(themeName) {
  document.body.classList.remove("theme-emerald-black", "theme-red-black", "theme-blue-black");
  if (themeName) {
    document.body.classList.add(themeName);
    localStorage.setItem("orya_theme_name", themeName);
    const preset = ORYA_THEME_FONTS[themeName];
    if (preset) {
      applyOryaFont(preset.font, preset.color);
      const sel = document.getElementById("oryaSidebarFontSelect");
      if (sel) sel.value = preset.font;
    }
  }
}

function applyOryaAboutLang(lang) {
  const activeLang = lang || localStorage.getItem("orya_lang") || localStorage.getItem("lang") || "fa";
  const dict = ORYA_ABOUT_TRANSLATIONS[activeLang] || ORYA_ABOUT_TRANSLATIONS.fa;
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (dict[key]) {
      el.textContent = dict[key];
    }
  });
}

function initOryaSidebarFontControl() {
  const sidebar = document.querySelector(".sidebar");
  if (!sidebar || document.getElementById("oryaSidebarFontBox")) return;

  const box = document.createElement("div");
  box.id = "oryaSidebarFontBox";
  box.className = "sidebar-font-box";

  const icon = document.createElement("span");
  icon.id = "oryaSidebarFontIcon";
  icon.className = "sidebar-font-icon";
  icon.textContent = "Aa";

  const select = document.createElement("select");
  select.id = "oryaSidebarFontSelect";
  select.className = "sidebar-font-select";
  select.setAttribute("aria-label", "Select Font");

  ORYA_FONT_OPTIONS.forEach((optData) => {
    const opt = document.createElement("option");
    opt.value = optData.value;
    opt.textContent = optData.label;
    opt.dataset.color = optData.color;
    select.appendChild(opt);
  });

  const savedTheme = localStorage.getItem("orya_theme_name") || "theme-emerald-black";
  applyOryaTheme(savedTheme);

  const savedFont = localStorage.getItem("orya_font_family");
  const savedColor = localStorage.getItem("orya_font_color");
  if (savedFont) {
    select.value = savedFont;
    applyOryaFont(savedFont, savedColor || "#34d399");
  }

  select.addEventListener("change", (e) => {
    const chosen = e.target.selectedOptions[0];
    applyOryaFont(e.target.value, chosen ? chosen.dataset.color : "#34d399");
  });

  box.appendChild(icon);
  box.appendChild(select);

  const bottomSection = sidebar.querySelector(".sidebar-bottom");
  if (bottomSection) {
    bottomSection.prepend(box);
  } else {
    sidebar.appendChild(box);
  }
}

window.addEventListener("DOMContentLoaded", () => {
  initOryaSidebarFontControl();
  const langSelect = document.getElementById("sideLang");
  const initialLang = (langSelect && langSelect.value) || localStorage.getItem("orya_lang") || "fa";
  applyOryaAboutLang(initialLang);

  if (langSelect) {
    langSelect.addEventListener("change", (e) => {
      localStorage.setItem("orya_lang", e.target.value);
      applyOryaAboutLang(e.target.value);
    });
  }
});

