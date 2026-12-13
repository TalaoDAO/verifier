'use strict';
const main = document.querySelector('main');
const en = main.dataset.lang === 'en';
const labels = en ? {pending:'Waiting for verification…', verified:'Verification succeeded! Return to your agent.', failed:'Verification was not successful. Return to your agent to start again.', expired:'This request has expired. Return to your agent to start again.', unavailable:'Verification service temporarily unavailable. Retrying…'} : {pending:'En attente de vérification…', verified:'Vérification réussie. Retournez dans votre agent.', failed:'La vérification n’a pas abouti. Retournez dans votre agent pour recommencer.', expired:'Cette demande a expiré. Retournez dans votre agent pour recommencer.', unavailable:'Service de vérification momentanément indisponible. Nouvelle tentative…'};
let stopped = false;
function display(status) {
  document.querySelector('#status').textContent = labels[status] || labels.failed;
  if (['verified','failed','expired'].includes(status)) {
    stopped = true;
    document.querySelector('#presentation').replaceChildren();
    document.querySelector('#countdown').textContent = '';
  }
}
function tick() {
  if (stopped) return;
  const seconds = Math.max(0, Math.ceil(Number(main.dataset.expires) - Date.now()/1000));
  document.querySelector('#countdown').textContent = (en ? 'Expires in ' : 'Expiration dans ') + Math.floor(seconds/60) + ':' + String(seconds%60).padStart(2,'0');
  if (!seconds) display('expired');
}
async function poll() {
  tick();
  if (stopped) return;
  try {
    const response = await fetch(main.dataset.statusUrl, {cache:'no-store', credentials:'omit', redirect:'error'});
    const data = await response.json();
    if (!stopped) display(response.ok ? data.status : 'unavailable');
  } catch (_) { if (!stopped) display('unavailable'); }
  if (!stopped) setTimeout(poll, 3000);
}
setInterval(tick,1000);
poll();
