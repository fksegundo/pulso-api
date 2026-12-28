const TITLES = {
  en: 'pulso-api: multi-account WhatsApp HTTP API',
  pt: 'pulso-api: API HTTP multi-conta para WhatsApp',
};
const REPO = 'fksegundo/pulso-api';
let lang = 'en';

const texts = [...document.querySelectorAll('[data-pt]')];
const labels = [...document.querySelectorAll('[data-pt-label]')];
const alts = [...document.querySelectorAll('[data-pt-alt]')];
texts.forEach(el => { el.dataset.en = el.textContent; });
labels.forEach(el => { el.dataset.enLabel = el.getAttribute('aria-label'); });
alts.forEach(el => { el.dataset.enAlt = el.alt; });

function setLang(next) {
  lang = next;
  document.documentElement.lang = lang === 'pt' ? 'pt-BR' : 'en';
  document.title = TITLES[lang];
  texts.forEach(el => { el.textContent = el.dataset[lang]; });
  labels.forEach(el => el.setAttribute('aria-label', el.dataset[`${lang}Label`]));
  alts.forEach(el => { el.alt = el.dataset[`${lang}Alt`]; });
  document.querySelectorAll('[data-lang]').forEach(b => b.setAttribute('aria-pressed', b.dataset.lang === lang));
}

function setText(el, en, pt) {
  Object.assign(el.dataset, { en, pt });
  el.textContent = el.dataset[lang];
}

let saved = null;
try { saved = localStorage.getItem('pulso-lang'); } catch {}
const q = new URLSearchParams(location.search).get('lang');
setLang((q === 'en' || q === 'pt') ? q : (saved === 'en' || saved === 'pt') ? saved : navigator.language.toLowerCase().startsWith('pt') ? 'pt' : 'en');

document.querySelectorAll('[data-lang]').forEach(b => b.addEventListener('click', () => {
  setLang(b.dataset.lang);
  try { localStorage.setItem('pulso-lang', lang); } catch {}
}));

document.querySelectorAll('.copy').forEach(b => b.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(b.parentElement.querySelector('code').textContent);
    b.textContent = lang === 'pt' ? 'Copiado' : 'Copied';
  } catch {
    b.textContent = lang === 'pt' ? 'Falhou' : 'Failed';
  }
  setTimeout(() => { b.textContent = b.dataset[lang]; }, 1600);
}));

const downloadLink = document.getElementById('download');
if (downloadLink) {
  fetch(`https://api.github.com/repos/${REPO}/releases/latest`)
    .then(async res => {
      if (!res.ok) return;
      const release = await res.json();
      const asset = release.assets.find(a => a.name === 'pulso-api');
      if (!asset) return;
      downloadLink.href = asset.browser_download_url;
      setText(downloadLink, `Download ${release.tag_name}`, `Baixar ${release.tag_name}`);
    })
    .catch(() => {});
}
