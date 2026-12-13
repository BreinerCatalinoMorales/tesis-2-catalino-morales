'use strict';
const $=id=>document.getElementById(id);
const states={pending:'Sin analizar',queued:'En cola',running:'Analizando',completed:'Finalizada',error:'Error'};
const parts={development:'Desarrollo',validation:'Validación',final_test:'Prueba reservada'};
const detectors={aminer:'AMiner',wazuh:'Wazuh',suricata:'Suricata'};
const decisions={investigar:'Investigar',descartar:'Proponer descarte',revision:'Requiere revisión'};
const escape=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let page=1,pages=1,selected=null,detail=null,currentJob=null,timer=null,view='alerts',queryVersion=0;
async function api(url,body){const response=await fetch(url,body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});const data=await response.json();if(!response.ok)throw Error(data.error||'No se pudo completar la solicitud.');return data;}
function badge(state){return `<span class="badge ${escape(state)}">${escape(states[state]||state)}</span>`;}
function message(text){$('message').hidden=!text;$('message').textContent=text||'';}
async function loadAlerts(){
 const version=++queryVersion;
 const params=new URLSearchParams({page,q:$('search').value,detector:$('detector').value,partition:$('partition').value,status:$('status').value});
 try{const data=await api('/api/alerts?'+params);if(version!==queryVersion)return;page=data.page;pages=data.pages;
 $('total').textContent=data.total.toLocaleString('es-PE');$('pending').textContent=data.counts.pending.toLocaleString('es-PE');$('processing').textContent=data.counts.queued+data.counts.running;$('completed').textContent=data.counts.completed;$('error-count').textContent=data.counts.error?`${data.counts.error} con error · consultar historial`:'Resultados registrados';
 $('filtered').textContent=`${data.filtered.toLocaleString('es-PE')} resultados`;$('page-label').textContent=`Página ${page} de ${pages}`;$('prev').disabled=page<=1;$('next').disabled=page>=pages;
 $('alert-rows').innerHTML=data.items.length?data.items.map(row=>`<tr class="alert-row ${selected===row.id?'selected':''}" data-id="${escape(row.id)}" tabindex="0" aria-label="Seleccionar ${escape(row.description)}"><td><span class="description" title="${escape(row.description)}">${escape(row.description)}</span><small>${escape(detectors[row.detector])} · ${escape(parts[row.partition])} · ${escape(row.id.split(':')[1].slice(0,8))}</small></td><td><span class="level">${row.level===null?'—':escape(row.level)}</span></td><td>${badge(row.status)}</td></tr>`).join(''):'<tr><td colspan="3">No hay alertas que coincidan con los filtros.</td></tr>';
 for(const row of $('alert-rows').querySelectorAll('[data-id]')){row.onclick=()=>selectAlert(row.dataset.id);row.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();selectAlert(row.dataset.id);}};}
 }catch(error){$('filtered').textContent='No se pudo cargar la bandeja';message(error.message);}
}
async function selectAlert(id){
 clearTimeout(timer);selected=id;currentJob=null;message('');$('review-form').reset();$('review-message').textContent='';$('results').hidden=true;$('execution-link').hidden=true;$('job-progress').hidden=true;
 try{const row=await api('/api/alert?id='+encodeURIComponent(id));if(selected!==id)return;detail=row;$('empty-detail').hidden=true;$('detail').hidden=false;
 $('detail-detector').textContent=`${detectors[row.input.detector]} / ${row.cohort}`;$('detail-title').textContent=row.input.description;$('detail-id').textContent=row.source_id;
 $('detail-meta').innerHTML=`<span>${escape(parts[row.partition])}</span><span>Nivel ${row.input.level??'no disponible'}</span><span>Entrada normalizada</span>`;
 $('input-content').textContent=JSON.stringify(row.input,null,2);$('input-details').open=false;
 $('alert-history').innerHTML=row.history.length?'<div class="mini-history">Análisis de esta alerta'+row.history.map(h=>`<button data-job="${escape(h.id)}">${escape(states[h.status])} · ${escape(new Date(h.created).toLocaleString('es-PE'))}</button>`).join('')+'</div>':'';
 for(const b of $('alert-history').querySelectorAll('[data-job]'))b.onclick=()=>watchJob(b.dataset.job,id);
 if(row.history.length)watchJob(row.history[0].id,id);else setState('pending');loadAlerts();
 }catch(error){message(error.message);}
}
function setState(state){$('detail-state').className='badge '+state;$('detail-state').textContent=states[state]||state;const busy=['queued','running'].includes(state);$('analyze').disabled=busy;$('analyze').innerHTML=busy?(state==='queued'?'En cola…':'Analizando…'):(state==='completed'?'Volver a analizar <span>→</span>':'Analizar con n8n <span>→</span>');$('job-progress').hidden=!busy;$('job-state').textContent=states[state]||state;$('job-explanation').textContent=state==='queued'?'Esperando al procesador local.':'Solicitud enviada al webhook de n8n. El estado se consulta al servidor.';}
async function analyze(){if(!selected)return;const id=selected;$('analyze').disabled=true;message('');try{const job=await api('/api/analyze',{alert_id:id});if(selected===id){$('results').hidden=true;$('execution-link').hidden=true;watchJob(job.job_id,id);}loadAlerts();}catch(error){message(error.message);$('analyze').disabled=false;}}
async function watchJob(jobId,alertId,attempt=0){
 clearTimeout(timer);currentJob=jobId;
 try{const job=await api('/api/job?id='+encodeURIComponent(jobId));if(selected!==alertId||currentJob!==jobId)return;setState(job.status);
 if(job.execution){$('execution-link').href=job.execution.url;$('execution-link').textContent=`Ver ejecución #${job.execution.id} en n8n ↗`;$('execution-link').hidden=false;$('executed-nodes').innerHTML=job.execution.executed_nodes.map(name=>`<li>${escape(name)}</li>`).join('');$('node-details').hidden=!job.execution.executed_nodes.length;}
 if(job.status==='completed'&&job.response){renderResults(job.response);renderReviews(job.reviews||[]);message('');}
 if(job.status==='error'){message(job.error||'El análisis no pudo completarse. Revisa la ejecución de n8n.');$('results').hidden=true;}
 if(['queued','running'].includes(job.status)||(job.status==='completed'&&!job.execution&&attempt<15))timer=setTimeout(()=>watchJob(jobId,alertId,attempt+1),1200);
 if(['completed','error'].includes(job.status))loadAlerts();
 }catch(error){message(error.message);$('analyze').disabled=false;}
}
function renderResults(response){
 const names={rules:'Reglas explícitas',ml:'Machine learning',llm:'Modelo de lenguaje local'};
 const reasons={explicit_threat_cue:'Indicio explícito de amenaza.',privilege_activity:'Actividad de privilegios.',denial_or_auth_failure:'Denegación o fallo de autenticación.',insufficient_rule_evidence:'Evidencia insuficiente para una regla concluyente.',unchanged_apparmor_profile:'Perfil AppArmor sin cambios.',successful_service_lifecycle:'Inicio o parada de servicio con resultado exitoso.',package_management_signature:'Patrón de gestión de paquetes.',dns_shape:'Características de nombre DNS para investigar.'};
 const missing={authorization:'autorización',prior_activity:'actividad previa',asset_role:'función del activo',network_context:'contexto de red',insufficient_evidence:'evidencia insuficiente'};
 $('result-cards').innerHTML=['rules','ml','llm'].filter(key=>response.results[key]).map(key=>{
 const r=response.results[key];let body='';
 if(key==='rules')body=escape(reasons[r.reason]||r.reason||'Sin motivo registrado.');
 if(key==='ml')body=`Puntuación: <code>${Number(r.score).toFixed(4)}</code> · Umbral fijado: <code>${escape(r.threshold)}</code><br>Modelo: ${escape(r.model)}<br>La puntuación no se presenta como confianza calibrada.`;
 if(key==='llm'){
 const record=r.record;
 if(!record)body='Servicio no disponible: '+escape(r.reason||r.status)+'. Se conserva revisión humana.';
 else{
 const raw=record.raw_decision, effective=record.effective_decision;
 const errors=record.errors||[];
 const reviewReason=record.technical_error?'Fallo técnico: no hay una recomendación utilizable.':raw==='requiere_revision'?'Abstención del modelo: considera insuficiente la evidencia.':effective==='requiere_revision'?'Control posterior: la recomendación no superó la validación de evidencia.':'Recomendación respaldada por el control literal.';
 body=`<p class="review-reason">${escape(reviewReason)}</p>Decisión original: <strong>${escape(raw==='requiere_revision'?'Requiere revisión':decisions[raw]||'No disponible')}</strong><br>Esquema: ${record.schema_valid?'válido':'no válido'} · Citas: ${record.citations_valid?'respaldadas literalmente':'no superan el control literal'}`;
 if(record.technical_error)body+='<br>'+escape(record.technical_error);
 if(errors.length)body+='<br>Control: '+errors.map(x=>escape(x.startsWith('unsupported_quote:')?'Cita no literal en '+x.split(':')[1]:x)).join('; ');
 if(record.parsed?.evidence?.length)body+=record.parsed.evidence.map(e=>`<div class="evidence"><code>${escape(e.field_id)}</code> «${escape(e.quote)}»</div>`).join('');
 if(record.parsed?.missing_context?.length)body+='<br>Contexto solicitado por el modelo: '+record.parsed.missing_context.map(x=>escape(missing[x]||x)).join(', ');
 body+='<br>Solicitar contexto no demuestra que la actividad fuera maliciosa o no autorizada.<br>Una cita literal no garantiza que la interpretación sea correcta.';}
 }
 return `<article class="result-card"><div class="result-head"><strong>${escape(names[key])}</strong><span class="decision ${escape(r.decision)}">${escape(decisions[r.decision]||r.decision)}</span></div><div class="result-body">${body}</div></article>`;
 }).join('');$('results').hidden=false;
}
async function showHistory(){view='history';clearTimeout(timer);$('alerts-view').hidden=true;$('history-view').hidden=false;$('nav-alerts').classList.remove('active');$('nav-history').classList.add('active');$('page-title').textContent='Historial de análisis';$('crumb').textContent='Historial de análisis';$('page-subtitle').textContent='Intentos reales y resultados conservados por la consola local.';
 try{const data=await api('/api/history');$('history-items').innerHTML=data.items.length?data.items.map(j=>`<div class="history-row" data-alert="${escape(j.alert_id)}" data-job="${escape(j.id)}" tabindex="0"><div><strong>${escape(j.description||j.alert_id)}</strong><small>${escape(detectors[j.detector]||'')} · ${escape(new Date(j.created).toLocaleString('es-PE'))} · ${escape(j.id.slice(0,12))}</small></div>${badge(j.status)}</div>`).join(''):'<div class="empty"><h2>Aún no hay análisis</h2><p>Selecciona una alerta en la bandeja para comenzar.</p></div>';for(const el of $('history-items').querySelectorAll('[data-alert]')){el.onclick=async()=>{showAlerts();await selectAlert(el.dataset.alert);watchJob(el.dataset.job,el.dataset.alert);};el.onkeydown=e=>{if(e.key==='Enter')el.click();};}}catch(error){message(error.message);}}
function showAlerts(){view='alerts';$('alerts-view').hidden=false;$('history-view').hidden=true;$('nav-history').classList.remove('active');$('nav-alerts').classList.add('active');$('page-title').textContent='Bandeja de alertas';$('crumb').textContent='Bandeja de alertas';$('page-subtitle').textContent='Explora una alerta, revisa su evidencia y envíala al flujo de análisis.';loadAlerts();}
let debounce;for(const id of ['detector','partition','status'])$(id).onchange=()=>{page=1;loadAlerts();};$('search').oninput=()=>{clearTimeout(debounce);debounce=setTimeout(()=>{page=1;loadAlerts();},220);};$('prev').onclick=()=>{page--;loadAlerts();};$('next').onclick=()=>{page++;loadAlerts();};$('analyze').onclick=analyze;$('show-input').onclick=()=>{$('input-details').open=!$('input-details').open;};$('nav-alerts').onclick=showAlerts;$('nav-history').onclick=showHistory;$('refresh-history').onclick=showHistory;loadAlerts();

const humanDecisions={benign:'Cerrar como benigno',escalate:'Escalar para investigación',information:'Solicitar información'};
function renderReviews(rows){document.querySelector('.human-note').textContent=rows.length?'Decisión del analista registrada · No se ejecutó contención.':'Revisión humana pendiente · No se ejecutó contención.';$('review-history').innerHTML=rows.length?rows.map((r,i)=>`<article class="human-entry"><strong>${i===0?'Última decisión: ':'Decisión anterior: '}${escape(humanDecisions[r.decision])}</strong><small>${escape(new Date(r.created).toLocaleString('es-PE'))} · Analista local</small><p>${escape(r.note)}</p></article>`).join(''):'<p>Sin decisión humana registrada para este intento.</p>';}
$('review-form').onsubmit=async e=>{e.preventDefault();if(!currentJob)return;const jobId=currentJob,alertId=selected;const b=e.submitter;b.disabled=true;try{await api('/api/review',{job_id:jobId,decision:$('review-decision').value,note:$('review-note').value});if(jobId===currentJob){$('review-message').textContent='Decisión guardada en el historial.';$('review-form').reset();await watchJob(jobId,alertId);}}catch(error){$('review-message').textContent=error.message;}finally{b.disabled=false;}};
async function loadReplay(){try{const data=await api('/api/replay'),r=data.run;const active=r?.status==='running';$('replay-start').disabled=active;$('replay-stop').disabled=!active;for(const id of ['replay-count','replay-interval','replay-detector'])$(id).disabled=active;
 $('replay-state').textContent=r?({running:'Reproduciendo',completed:'Llegadas completadas',stopped:'Detenida',error:'Error'}[r.status]||r.status):'Detenida';
 $('replay-explanation').textContent=r?`${r.next_index} de ${r.total} llegadas enviadas · intervalo ${r.interval_seconds} s. Los análisis pueden seguir en cola. ${r.error||''}`:'Cada llegada se envía automáticamente a n8n. Detener no cancela análisis ya enviados.';
 $('arrivals').innerHTML=data.arrivals.length?'<h3>Últimas llegadas simuladas</h3>'+data.arrivals.slice(0,8).map(a=>`<button class="arrival" data-alert="${escape(a.alert_id)}" data-job="${escape(a.job_id)}"><span>${escape(a.description)}<small>${escape(new Date(a.arrived).toLocaleTimeString('es-PE'))} · ${escape(a.alert_id)}</small></span>${badge(a.status)}</button>`).join(''):'';
 for(const el of $('arrivals').querySelectorAll('[data-alert]'))el.onclick=async()=>{showAlerts();await selectAlert(el.dataset.alert);watchJob(el.dataset.job,el.dataset.alert);};
 if(active||data.arrivals.some(a=>['queued','running'].includes(a.status)))if(view==='alerts')loadAlerts();
 }catch(error){$('replay-message').textContent=error.message;}}
$('replay-start').onclick=async()=>{try{$('replay-message').textContent='';await api('/api/replay/start',{count:Number($('replay-count').value),interval_seconds:Number($('replay-interval').value),detector:$('replay-detector').value});await loadReplay();}catch(error){$('replay-message').textContent=error.message;}};
$('replay-stop').onclick=async()=>{try{await api('/api/replay/stop',{});$('replay-message').textContent='Llegadas detenidas. Los análisis enviados siguen su curso.';await loadReplay();}catch(error){$('replay-message').textContent=error.message;}};
loadReplay();setInterval(loadReplay,2500);
