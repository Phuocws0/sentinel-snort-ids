'use strict';
const $ = (s, root = document) => root.querySelector(s);
const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const names = {icmp:'ICMP',scan:'TCP SYN',sqli:'SQLi pattern',xss:'XSS pattern',http_probe:'Lab marker',other:'Rule khác'};
const statuses = {new:'Chưa xem',investigating:'Đang kiểm tra',confirmed:'Đáng ngờ',false_positive:'Báo nhầm',closed:'Đã đóng'};
const pages = {overview:['Tổng quan giám sát','Quan sát cảnh báo. Kiểm tra bằng chứng. Ghi lại kết luận.'],alerts:['Cảnh báo mạng','Tìm theo IP, thông điệp hoặc SID. Dữ liệu gốc được giữ để đối chiếu.'],incidents:['Hồ sơ xem xét','Nhóm cảnh báo theo nguồn, đích, loại và cửa sổ cố định 60 giây.'],evaluation:['Đánh giá phát hiện','Chỉ số được tính từ từng lượt thử có nhãn, không suy ra từ số cảnh báo.'],lab:['Rule & môi trường lab','Bộ rule giáo dục, hướng dẫn chạy và giới hạn của phương pháp.']};
const state = {page:'overview',dataset:'demo',snapshot:null,filter:'',severity:'all',category:'all',review:'all',pageSize:50,loading:false};
state.start='';state.end='';state.reloadRequested=false;
state.alertRows=[];state.alertOffset=0;state.alertRequest=0;state.snapshotCompact=false;state.mlDataset='mixed-live';
pages.sources=['Nguồn & lịch sử','Lịch sử nhập, giả định thời gian và các lần cập nhật nhận xét.'];
pages.ml=['Thực nghiệm Machine Learning','So sánh mô hình cây trên dữ liệu công khai và Hybrid với Snort C trên PCAP lab.'];
let timer, toastTimer;
async function api(path, options = {}) {
  const response = await fetch(path, {headers:{'Content-Type':'application/json'},...options});
  const result = await response.json();
  if (!response.ok) throw new Error(typeof result.detail==='string' ? result.detail : JSON.stringify(result.detail ?? result));
  return result;
}
const time = value => new Date(value).toLocaleTimeString('vi-VN',{hour:'2-digit',minute:'2-digit',second:'2-digit'});
const fullTime = value => new Date(value).toLocaleString('vi-VN');
const percent = value => value == null ? '—' : `${(value*100).toFixed(1)}%`;
const percent2 = value => value == null ? '—' : `${(value*100).toFixed(2)}%`;
const severity = value => `<span class="badge ${esc(value)}">${{high:'Cao',medium:'Vừa',low:'Thấp'}[value] || esc(value)}</span>`;
const statusBadge = value => `<span class="badge status ${esc(value)}">${esc(statuses[value] || value)}</span>`;
function toast(message) { $('#toast').textContent=message;$('#toast').classList.remove('hidden');clearTimeout(toastTimer);toastTimer=setTimeout(()=>$('#toast').classList.add('hidden'),4500); }
function showError(error) { $('#error').textContent=error.message || String(error);$('#error').classList.remove('hidden'); }
function empty(title, text='Chọn “Nhập dữ liệu” hoặc chuyển sang dataset demo để xem giao diện.') { return `<div class="empty"><strong>${esc(title)}</strong>${esc(text)}</div>`; }
function displayProvenance(data) {
  const ml=state.page==='ml';
  $('#provenance').classList.toggle('imported',ml||!data.synthetic);
  $('#provenance').textContent=ml?'THỰC NGHIỆM ML OFFLINE · Kết quả từ bộ flow công khai và PCAP lab đã lưu. Đơn vị đánh giá được ghi riêng.':data.synthetic?'DEMO · Dữ liệu mô phỏng để trình diễn. Các cảnh báo và tỷ lệ ở dataset này không phải kết quả đo Snort thực tế.':`DỮ LIỆU NHẬP · ${state.dataset} · Log do người dùng cung cấp; chưa xác thực nguồn. App không xác nhận cảm biến đang chạy.`;
  for(const selector of ['.dataset-label','.time-range','#sensor-strip','#open-import','#open-history'])$(selector).classList.toggle('hidden',ml);
}
async function load(render = true) {
  if(state.loading){state.reloadRequested=true;return;}state.loading=true;$('#refresh').disabled=true;
  const requested=state.dataset;
  const compact=state.page==='alerts';
  try {
    const params=new URLSearchParams({dataset:requested});if(state.start)params.set('start',state.start);if(state.end)params.set('end',state.end);
    if(compact)params.set('metadata_only','true');
    const [data, datasets]=await Promise.all([api(`/api/snapshot?${params}`),api('/api/datasets')]);
    if(requested!==state.dataset||(compact&&state.page!=='alerts')){state.reloadRequested=true;return;}
    state.snapshot=data;state.snapshotCompact=compact;$('#dataset').innerHTML=datasets.datasets.map(d=>`<option value="${esc(d)}">${esc(d)}</option>`).join('');$('#dataset').value=state.dataset;
    $('#connection').textContent='API kết nối';$('#connection').classList.add('ok');$('#error').classList.add('hidden');
    displayProvenance(data);
    $('#last-updated').textContent=`Cập nhật ${new Date().toLocaleTimeString('vi-VN')} · Tự làm mới 10 giây`;
    $('#sensor-strip').innerHTML=(data.sensors||[]).map(s=>`<span class="sensor-chip ${s.fresh&&['running','watching'].includes(s.reported_state)?'fresh':''}">${esc(s.sensor_id)} · ${esc(s.mode)} · ${esc(s.fresh?s.reported_state:'stale')} · ${s.age_seconds}s trước <small>(agent khai báo)</small></span>`).join('');
    if(render){if(['alerts','incidents'].includes(state.page)&&$('#search'))await updateTable();else await renderPage();}
  } catch(error){showError(error);$('#connection').textContent='API mất kết nối';$('#connection').classList.remove('ok');}
  finally{state.loading=false;$('#refresh').disabled=false;if(state.reloadRequested){state.reloadRequested=false;load();}}
}
function panel(title, body, extra='') {return `<section class="panel"><div class="panel-header"><h2>${esc(title)}</h2>${extra}</div>${body}</section>`;}
const mlNames={Snort_C:'Snort C',ML_RF:'Random Forest',Hybrid_OR:'Hybrid OR'};
const mlSets={'abc-holdout':'A/B/C holdout · PCAP tổng hợp','mixed-live':'Mixed-live · capture lần đầu','mixed-repeat-live':'Mixed-live · capture lặp'};
function mlCard(metrics,title) {
  return `<section class="eval-card"><h3>${esc(title)} <small class="muted">· ${metrics.n} lượt</small></h3><div class="confusion">${['tp','fp','tn','fn'].map(k=>`<div>${k.toUpperCase()}<strong>${metrics[k]}</strong></div>`).join('')}</div><div class="metrics">${[['Precision',metrics.precision],['Recall',metrics.recall],['F1',metrics.f1],['FPR',metrics.fpr]].map(([k,v])=>`<div>${k}<strong>${percent(v)}</strong></div>`).join('')}</div></section>`;
}
function renderMlComparison(dataset) {
  const m=dataset.metrics.configs;
  const cases=dataset.cases.map(r=>`<tr><td>${esc(r.scenario)}</td><td>${r.label?'Attack':'Benign'}</td><td>${r.flow_count}</td><td>${r.max_score.toFixed(3)}</td><td>${r.snort?'Có':'—'}</td><td>${r.ml?'Có':'—'}</td><td>${r.hybrid?'Có':'—'}</td></tr>`).join('');
  $('#ml-comparison').innerHTML=`<div class="eval-cards">${['Snort_C','ML_RF','Hybrid_OR'].map(k=>mlCard(m.find(c=>c.config===k),mlNames[k])).join('')}</div><p class="muted">Mỗi lượt là một PCAP tổng hợp hoặc workload của một nguồn. ML báo positive nếu ít nhất một flow có điểm lớp tấn công ≥ 0,5. Hybrid OR báo positive khi ít nhất một phương pháp phát hiện. Điểm mô hình chưa hiệu chỉnh xác suất.</p>${panel('Quyết định theo từng kịch bản',`<div class="table-wrap evaluation-table"><table><thead><tr><th>Kịch bản</th><th>Nhãn</th><th>Flows</th><th>Điểm ML max</th><th>Snort</th><th>ML</th><th>Hybrid</th></tr></thead><tbody>${cases}</tbody></table></div>`)}`;
}
function renderMl(result) {
  if(!result.available){$('#content').innerHTML=empty('Chưa có phép đo ML',result.note);return;}
  const p=result.public,l=result.lab,m=p.metrics;
  const train=Object.values(p.split.train_labels).reduce((sum,n)=>sum+n,0);
  const labels=p.per_label.map(r=>`<tr><td>${esc(r.label)}</td><td>${r.predicted_benign+r.predicted_attack}</td><td>${r.predicted_benign}</td><td>${r.predicted_attack}</td><td>${percent2(r.predicted_attack/(r.predicted_attack+r.predicted_benign))}</td></tr>`).join('');
  const importance=p.importance.map(r=>`<div class="bar-item"><div class="bar-caption"><span>${esc(r.feature)}</span><span>${percent2(r.importance)}</span></div><div class="bar-track"><div class="bar-fill" style="width:${r.importance*100}%"></div></div></div>`).join('');
  $('#content').innerHTML=`<div class="notice">CICIDS2017 Improved · Random Forest nhị phân · chia theo ngày: thứ Hai–thứ Năm huấn luyện, thứ Sáu kiểm thử. Dữ liệu đã hiệu chỉnh; kết quả public tính theo flow, kết quả lab tính theo lượt thử.</div><div class="stats ml-stats">${[['Flow huấn luyện',train.toLocaleString('vi-VN'),'Reservoir theo ngày và nhãn'],['Flow kiểm thử',m.n.toLocaleString('vi-VN'),'Thứ Sáu, không lấy mẫu'],['F1 public',percent2(m.f1),'Trên test flow công khai'],['Accuracy public',percent2(m.accuracy),'Trên test flow công khai']].map(([label,value,note])=>`<section class="stat"><div class="stat-top">${esc(label)}</div><strong>${esc(value)}</strong><small>${esc(note)}</small></section>`).join('')}</div><div class="charts ml-charts">${panel('Kết quả kiểm thử public',`<div class="panel-body"><div class="confusion">${['tp','fp','tn','fn'].map(k=>`<div>${k.toUpperCase()}<strong>${m[k].toLocaleString('vi-VN')}</strong></div>`).join('')}</div><div class="metrics">${[['Precision',m.precision],['Recall',m.recall],['F1',m.f1],['FPR',m.fpr]].map(([k,v])=>`<div>${k}<strong>${percent2(v)}</strong></div>`).join('')}</div><p class="muted">${p.model.parameters.n_estimators} cây · ${p.features.length} đặc trưng flow · ngưỡng ${p.model.threshold}. Label Attempted tính là dấu hiệu tấn công.</p></div>`)}${panel('Đặc trưng có importance cao',`<div class="panel-body ml-importance">${importance}</div>`)}</div>${panel('Kết quả theo nhãn gốc trên public test',`<div class="table-wrap"><table><thead><tr><th>Nhãn</th><th>Số flow</th><th>Dự đoán benign</th><th>Dự đoán attack</th><th>Tỷ lệ positive</th></tr></thead><tbody>${labels}</tbody></table></div>`)}<section class="ml-lab-section"><div class="panel-header"><h2>So sánh trên PCAP Sentinel</h2><label for="ml-dataset">Tập kiểm thử<select id="ml-dataset">${l.datasets.map(d=>`<option value="${esc(d.dataset)}" ${d.dataset===state.mlDataset?'selected':''}>${esc(mlSets[d.dataset]||d.dataset)}</option>`).join('')}</select></label></div><p class="notice">Các kết quả dưới đây dùng cùng nhãn và PCAP cho Snort, Random Forest và Hybrid OR. Mô hình được chốt sau huấn luyện, trước khi đọc public test và PCAP lab; độ phù hợp của cách trích xuất flow và miền dữ liệu có giới hạn.</p><div id="ml-comparison"></div></section>`;
  const select=$('#ml-dataset');const update=()=>{state.mlDataset=select.value;renderMlComparison(l.datasets.find(d=>d.dataset===select.value));};select.addEventListener('change',update);update();
}
function renderEnhanced(result) {
  if(!result.available)return;
  const p=result.public,f=result.fusion;
  const finalistRows=p.results.map(m=>{
    const v=result.finalists.find(x=>x.candidate===m.candidate).validation.metrics;
    return `<tr><td>${esc(m.candidate)} ${m.candidate===p.selected?'✓':''}</td><td>${percent2(v.f1)}</td><td>${percent2(m.metrics.f1)}</td><td>${percent2(m.metrics.fpr)}</td><td>${percent2(v.fpr)}</td><td>${percent2(m.metrics.recall)}</td><td>${m.threshold}</td></tr>`;
  }).join('');
  const sets={'fusion-calibration':'Hiệu chỉnh · PCAP tổng hợp', 'fusion-holdout':'Holdout mới · PCAP tổng hợp đồng thời',...mlSets};
  const labels={Snort_C:'Snort C',ML_Enhanced:'ML cải tiến',Hybrid_OR:'Hybrid OR',Hybrid_Tuned:'Hybrid hiệu chỉnh'};
  const policy=f.policy;
  const rule=policy.gate?'có kiểm tra SYN handshake':'giữ toàn bộ quyết định Snort';
  const threshold=policy.threshold>1?'tắt nhánh ML':`ngưỡng ML ${policy.threshold}`;
  $('#content').insertAdjacentHTML('afterbegin',`<section id="ml-enhanced" class="ml-lab-section"><div class="panel-header"><h2>ML cải tiến · so sánh 5 cấu hình</h2></div><div class="notice">Train thứ Hai–Tư, validation thứ Năm, test thứ Sáu. Mô hình được chọn trên validation: <strong>${esc(p.selected)}</strong> · ${p.features.length} đặc trưng · ngưỡng ${p.threshold}. Test thứ Sáu đã có trong thực nghiệm trước.</div>
  ${panel('So sánh trên dữ liệu công khai (theo flow)',`<div class="table-wrap"><table><thead><tr><th>Mô hình</th><th>Val F1</th><th>Test F1</th><th>Test FPR</th><th>Val FPR</th><th>Test Recall</th><th>Ngưỡng</th></tr></thead><tbody>${finalistRows}</tbody></table></div>`)}
  <div class="panel-header"><h2>Hybrid · so sánh theo lượt thử</h2><label for="ml-enhanced-dataset">Tập đánh giá<select id="ml-enhanced-dataset">${f.datasets.map(d=>`<option value="${esc(d.dataset)}" ${d.dataset===(state.enhancedDataset||'fusion-holdout')?'selected':''}>${esc(sets[d.dataset]||d.dataset)}</option>`).join('')}</select></label></div>
  <p class="muted">Chính sách được chọn trên calibration (${rule}, ${threshold}). Kết quả offline sử dụng toàn bộ capture. Điểm ML chưa hiệu chỉnh xác suất. Tập holdout mới là lưu lượng tổng hợp.</p>
  <div id="ml-enhanced-comparison"></div></section><h2>Thực nghiệm Random Forest ban đầu</h2>`);
  const select=$('#ml-enhanced-dataset');
  const update=()=>{
    state.enhancedDataset=select.value;
    const d=f.datasets.find(x=>x.dataset===select.value);
    const rows=d.metrics.configs.map(m=>`<tr><td>${esc(labels[m.config])}</td><td>${percent2(m.f1)}</td><td>${percent2(m.fpr)}</td><td>${m.tp}</td><td>${m.fp}</td><td>${m.tn}</td><td>${m.fn}</td></tr>`).join('');
    const cases=d.cases.map(c=>`<tr><td>${esc(c.scenario)}</td><td>${c.label?'Attack':'Benign'}</td><td>${percent2(c.max_score)}</td><td>${c.handshake.completed_handshakes}/${c.handshake.syn_attempts}</td><td>${c.snort?'Có':'—'}</td><td>${c.decisions.Hybrid_Tuned?'Có':'—'}</td></tr>`).join('');
    $('#ml-enhanced-comparison').innerHTML=`<div class="table-wrap"><table><thead><tr><th>Phương pháp</th><th>F1</th><th>FPR</th><th>TP</th><th>FP</th><th>TN</th><th>FN</th></tr></thead><tbody>${rows}</tbody></table></div><details><summary>Quyết định từng lượt (${d.cases.length})</summary><div class="table-wrap"><table><thead><tr><th>Kịch bản</th><th>Nhãn</th><th>Điểm ML</th><th>Handshake</th><th>Snort</th><th>Hybrid</th></tr></thead><tbody>${cases}</tbody></table></div></details>`;
  };
  select.addEventListener('change',update);update();
}
function renderAdaptation(result) {
  if(!result.available)return;
  const r=result.report,shap=result.shap;
  const models={public:'Public · ngưỡng validation',Public_Frozen:'Public · ngưỡng cũ',lab14:'Lab XGBoost 14',lab26:'Lab XGBoost 26',transfer20:'Fine-tune +20 cây',transfer40:'Fine-tune +40 cây',aggregate26:'Lab aggregate 26',Snort_C:'Snort C',Snort_Gate:'Snort + TCP gate',Hybrid_OR:'Hybrid OR',Hybrid_Gate_ML:'Hybrid + TCP gate',Hybrid_Selected:'Hybrid được chọn'};
  const sets={validation:'Validation · 48 workload tổng hợp',holdout:'Holdout mới · 48 workload tổng hợp',...mlSets};
  const hold=r.datasets.find(d=>d.dataset==='holdout');
  const byConfig=(d,name)=>d.metrics.configs.find(m=>m.config===name);
  const modelRows=r.models.map(m=>`<tr><td>${esc(models[m.name])}${m.name===r.selected?' ✓':''}</td><td>${percent2(m.validation.f1)}</td><td>${percent2(byConfig(hold,m.name).f1)}</td><td>${percent2(byConfig(hold,m.name).fpr)}</td><td>${m.threshold}</td></tr>`).join('');
  const largest=Math.max(...shap.importance.map(f=>f.mean_abs),1e-12);
  const bars=shap.importance.slice(0,6).map(f=>`<div class="bar-item"><div class="bar-caption"><span>${esc(f.feature)}</span><span>${f.mean_abs.toFixed(3)}</span></div><div class="bar-track"><div class="bar-fill" style="width:${(f.mean_abs/largest*100).toFixed(1)}%"></div></div></div>`).join('');
  $('#content').insertAdjacentHTML('afterbegin',`<section id="ml-adaptation" class="ml-lab-section"><div class="panel-header"><h2>ML thích nghi với Sentinel</h2></div>
    <div class="notice">12 phiên PCAP tổng hợp · 192 workload. Train ${r.train_workloads}, validation ${r.validation_workloads}, holdout ${r.holdout_workloads}; mỗi phiên chỉ thuộc một tập. Model chọn trên validation: <strong>${esc(models[r.selected])}</strong>.</div>
    ${panel('Thích nghi và ablation đặc trưng',`<div class="table-wrap"><table><thead><tr><th>Mô hình</th><th>Val F1</th><th>Holdout F1</th><th>Holdout FPR</th><th>Ngưỡng</th></tr></thead><tbody>${modelRows}</tbody></table></div>`)}
    <div class="panel-header"><h2>Ablation Hybrid</h2><label for="ml-adapt-dataset">Tập đánh giá<select id="ml-adapt-dataset">${r.datasets.map(d=>`<option value="${esc(d.dataset)}" ${d.dataset===(state.adaptDataset||'holdout')?'selected':''}>${esc(sets[d.dataset]||d.dataset)}</option>`).join('')}</select></label></div>
    <p class="muted">Chính sách chọn qua validation: ${r.policy.gate?'TCP handshake gate':'giữ toàn bộ kết luận Snort'}, ngưỡng ML ${r.policy.threshold}. Các biến thể OR/gate dùng cùng score và ngưỡng; Snort + TCP gate đo riêng đóng góp handshake.</p>
    <div id="ml-adapt-comparison"></div>
    ${panel('Giải thích TreeSHAP · holdout mới',`<div class="panel-body"><p class="muted">Giá trị trung bình tuyệt đối của đóng góp vào log-odds lớp attack. Model chọn từ validation, đơn vị giải thích: ${esc(shap.unit)}.</p>${bars}<label for="ml-shap-case">Giải thích từng workload<select id="ml-shap-case">${shap.cases.map(c=>{const row=hold.cases.find(h=>h.run_id===c.run_id);return `<option value="${esc(c.run_id)}">${esc(row.scenario)} · ${esc(c.run_id)}</option>`;}).join('')}</select></label><div id="ml-shap-detail"></div></div>`)}
    <p class="muted">PCAP mới là lưu lượng tổng hợp; các phiên holdout chia riêng nhưng chung họ kịch bản. Kết quả mixed-live cũ là đánh giá chuyển miền hồi cứu. Điểm score và TreeSHAP dùng cho phân tích offline.</p>
    </section><h2>Thực nghiệm cải tiến trên dataset công khai</h2>`);
  const dataset=$('#ml-adapt-dataset');
  const update=()=>{
    state.adaptDataset=dataset.value;const d=r.datasets.find(x=>x.dataset===dataset.value);
    const names=['Snort_C','Snort_Gate','Public_Frozen',r.selected,'Hybrid_OR','Hybrid_Gate_ML','Hybrid_Selected'];
    const rows=names.map(n=>{const m=byConfig(d,n);return `<tr><td>${esc(models[n])}</td><td>${percent2(m.f1)}</td><td>${percent2(m.recall)}</td><td>${percent2(m.fpr)}</td><td>${m.tp}</td><td>${m.fp}</td><td>${m.tn}</td><td>${m.fn}</td></tr>`;}).join('');
    $('#ml-adapt-comparison').innerHTML=`<div class="table-wrap"><table><thead><tr><th>Phương pháp</th><th>F1</th><th>Recall</th><th>FPR</th><th>TP</th><th>FP</th><th>TN</th><th>FN</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  };
  dataset.addEventListener('change',update);update();
  const select=$('#ml-shap-case');
  const updateShap=()=>{
    const c=shap.cases.find(c=>c.run_id===select.value),row=hold.cases.find(r=>r.run_id===c.run_id);
    const top=shap.features.map((f,i)=>({feature:f,value:c.values[i],contribution:c.contributions[i]})).sort((a,b)=>Math.abs(b.contribution)-Math.abs(a.contribution)).slice(0,6);
    $('#ml-shap-detail').innerHTML=`<p>Score attack ${percent2(row.scores[r.selected])} · nhãn ${row.label?'attack':'benign'} · log-odds ${c.margin.toFixed(3)} · base ${c.base_value.toFixed(3)}</p><div class="table-wrap"><table><thead><tr><th>Feature</th><th>Giá trị</th><th>Đóng góp</th></tr></thead><tbody>${top.map(t=>`<tr><td>${esc(t.feature)}</td><td>${t.value.toLocaleString('vi-VN',{maximumFractionDigits:3})}</td><td class="${t.contribution>0?'warm':''}">${t.contribution>=0?'+':''}${t.contribution.toFixed(3)}</td></tr>`).join('')}</tbody></table></div><small class="muted">Dương tăng log-odds attack, âm giảm log-odds.</small>`;
  };
  select.addEventListener('change',updateShap);updateShap();
}
const ciText = (val, ci) => val == null ? '—' : `${percent(val)}${ci ? ` <small class="muted">[${percent(ci[0])}–${percent(ci[1])}]</small>` : ''}`;
const f1CiText = (val, ci, clusterCi, clusters) => `${ciText(val, ci)}${clusterCi ? `<br><small class="muted">cluster (${clusters} phiên): [${percent(clusterCi[0])}–${percent(clusterCi[1])}]</small>` : ''}`;
function renderCategoryTable(categories, title='Kết quả theo nhóm tấn công (Attack Category)') {
  if(!categories||!categories.length)return '';
  const rows=categories.map(c=>`<tr><td>${esc(c.category_label)}<br><small class="muted">${esc(c.scenarios.join(', '))}</small></td><td>${esc(c.config)}</td><td>${c.detected}/${c.total}</td><td>${c.is_attack?ciText(c.recall,c.recall_ci):ciText(c.fpr,c.fpr_ci)}</td><td>${c.is_attack?'Recall':'FPR (báo nhầm)'}</td></tr>`).join('');
  return panel(title,`<div class="table-wrap evaluation-table"><table><thead><tr><th>Nhóm / kịch bản</th><th>Cấu hình</th><th>Số lượt khớp</th><th>Tỷ lệ &amp; CI 95%</th><th>Ý nghĩa</th></tr></thead><tbody>${rows}</tbody></table></div>`);
}
function renderCiSummary(data) {
  if(!data||!data.available)return;
  $('#content').insertAdjacentHTML('afterbegin',`<section id="ml-category-ci" class="ml-lab-section"><div class="panel-header"><h2>Attack Category &amp; Khoảng tin cậy 95% (CI)</h2><label for="cat-ci-dataset">Tập dữ liệu<select id="cat-ci-dataset">${data.datasets.map(d=>`<option value="${esc(d.dataset)}" ${d.dataset===(state.catCiDataset||'ml-adaptation-holdout')?'selected':''}>${esc(d.title)}</option>`).join('')}</select></label></div><p class="muted">${esc(data.ci_method)} ${esc(data.note)}</p><div id="cat-ci-body"></div></section>`);
  const sel=$('#cat-ci-dataset');
  const update=()=>{
    state.catCiDataset=sel.value;
    const ds=data.datasets.find(d=>d.dataset===sel.value);if(!ds)return;
    const cfgRows=ds.configs.map(c=>`<tr><td>${esc(c.config)}</td><td>${c.tp}/${c.fp}/${c.tn}/${c.fn}</td><td>${ciText(c.precision,c.precision_ci)}</td><td>${ciText(c.recall,c.recall_ci)}</td><td>${f1CiText(c.f1,c.f1_ci,c.f1_cluster_ci,c.cluster_count)}</td><td>${ciText(c.fpr,c.fpr_ci)}</td></tr>`).join('');
    $('#cat-ci-body').innerHTML=panel('Chỉ số tổng hợp kèm CI 95%',`<div class="table-wrap evaluation-table"><table><thead><tr><th>Cấu hình</th><th>TP/FP/TN/FN</th><th>Precision [CI 95%]</th><th>Recall [CI 95%]</th><th>F1 [Bootstrap 95%]</th><th>FPR [CI 95%]</th></tr></thead><tbody>${cfgRows}</tbody></table></div>`)+renderCategoryTable(ds.categories);
  };
  sel.addEventListener('change',update);update();
}
function renderCalibration(cal, caps) {
  if(!cal||!cal.available)return;
  const r=cal.report,s=r.selected;
  const sets={validation:'Validation · 48 workload tổng hợp',holdout:'Holdout mới · 48 workload tổng hợp',...mlSets};
  const cfgNames={Snort_C:'Snort C',Snort_Gate:'Snort + TCP gate',Baseline_ML_Max:'ML gốc (max · raw)',Baseline_Hybrid:'Hybrid gốc (max · raw)',Calibrated_ML:`ML hiệu chỉnh (${s.aggregation} · ${s.calibrator})`,Calibrated_Hybrid:`Hybrid hiệu chỉnh (${s.aggregation} · ${s.calibrator})`};
  const topGrid=[...(cal.grid||[])].sort((a,b)=>(b.val_hybrid_f1-a.val_hybrid_f1)||(a.val_hybrid_fpr-b.val_hybrid_fpr)||(a.val_brier-b.val_brier)).slice(0,10);
  const gridRows=topGrid.map(g=>`<tr><td>${esc(g.model)}</td><td>${esc(g.aggregation)}</td><td>${esc(g.calibrator)}</td><td>${percent2(g.val_hybrid_f1)}</td><td>${percent2(g.val_hybrid_fpr)}</td><td>${g.val_brier.toFixed(4)}</td><td>${g.val_ece.toFixed(4)}</td></tr>`).join('');
  const captureOpts=(caps?.captures||[]).map(c=>`<option value="${esc(c.capture_id)}">${esc(c.label)}</option>`).join('');
  $('#content').insertAdjacentHTML('afterbegin',`<section id="ml-calibration" class="ml-lab-section">
    <div class="panel-header"><h2>Hiệu chỉnh xác suất &amp; Chấm điểm PCAP trực tiếp</h2></div>
    <div class="notice">Calibrator huấn luyện trên điểm OOF 6 phiên train (leave-one-session-out), chọn chính sách trên 3 phiên validation có ràng buộc FPR ≤ 30%: <strong>${esc(s.model)} + ${esc(s.aggregation)} + ${esc(s.calibrator)}</strong> · ngưỡng ML ${s.ml_threshold} · Hybrid ${s.fusion_policy.gate?'TCP gate':'không gate'} / ngưỡng ${s.fusion_policy.threshold}.</div>
    <div class="panel-header"><h3>So sánh Brier / ECE và Hybrid trước–sau hiệu chỉnh</h3><label for="ml-cal-dataset">Tập đánh giá<select id="ml-cal-dataset">${r.datasets.map(d=>`<option value="${esc(d.dataset)}" ${d.dataset===(state.calDataset||'holdout')?'selected':''}>${esc(sets[d.dataset]||d.dataset)}</option>`).join('')}</select></label></div>
    <div id="ml-cal-comparison"></div>
    <details><summary>Top 10 cấu hình trên tập validation (24 tổ hợp)</summary><div class="table-wrap"><table><thead><tr><th>Model</th><th>Gộp điểm</th><th>Calibrator</th><th>Val Hybrid F1</th><th>Val Hybrid FPR</th><th>Val Brier</th><th>Val ECE</th></tr></thead><tbody>${gridRows}</tbody></table></div></details>
    ${panel('Chấm điểm PCAP cục bộ (đã đăng ký / thực nghiệm)',`<div class="panel-body"><p class="muted">Chỉ chấm điểm PCAP đã đăng ký trong SQLite hoặc danh sách PCAP thực nghiệm cố định; không nhận đường dẫn tùy ý từ trình duyệt và không ghi vào bảng alert Snort.</p><div class="toolbar"><select id="ml-score-capture" aria-label="Chọn PCAP">${captureOpts||'<option value="">Chưa có PCAP</option>'}</select><input id="ml-score-source" aria-label="Lọc IP nguồn (tùy chọn)" placeholder="Lọc IPv4 nguồn (tùy chọn)…"><button id="ml-score-run" class="button primary" ${caps?.ml_ready&&captureOpts?'':'disabled'}>Chấm điểm ML</button></div>${caps?.ml_ready?'':'<p class="muted">Môi trường ML cục bộ (xgboost/joblib hoặc model đã kiểm chứng) chưa sẵn sàng trên máy này.</p>'}<div id="ml-score-output" aria-live="polite"></div></div>`)}
    </section><h2>Thích nghi miền và TreeSHAP</h2>`);
  const dsSelect=$('#ml-cal-dataset');
  const updateCal=()=>{
    state.calDataset=dsSelect.value;
    const d=r.datasets.find(x=>x.dataset===dsSelect.value);
    const c=d.calibration;
    const order=['Snort_C','Snort_Gate','Baseline_ML_Max','Calibrated_ML','Baseline_Hybrid','Calibrated_Hybrid'];
    const rows=order.map(k=>{const m=d.metrics.configs.find(x=>x.config===k);return `<tr><td>${esc(cfgNames[k]||k)}</td><td>${percent2(m.f1)}</td><td>${percent2(m.recall)}</td><td>${percent2(m.fpr)}</td><td>${m.tp}</td><td>${m.fp}</td><td>${m.tn}</td><td>${m.fn}</td></tr>`;}).join('');
    $('#ml-cal-comparison').innerHTML=`<div class="detail-grid"><div><small>Brier gốc (max · raw)</small><strong>${c.baseline_brier.toFixed(4)}</strong></div><div><small>Brier sau hiệu chỉnh</small><strong>${c.calibrated_brier.toFixed(4)}</strong></div><div><small>ECE gốc</small><strong>${c.baseline_ece.toFixed(4)}</strong></div><div><small>ECE sau hiệu chỉnh</small><strong>${c.calibrated_ece.toFixed(4)}</strong></div></div><div class="table-wrap"><table><thead><tr><th>Phương pháp</th><th>F1</th><th>Recall</th><th>FPR</th><th>TP</th><th>FP</th><th>TN</th><th>FN</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  };
  dsSelect.addEventListener('change',updateCal);updateCal();
  const runBtn=$('#ml-score-run');
  if(runBtn){
    runBtn.addEventListener('click',async()=>{
      const cid=$('#ml-score-capture').value,src=$('#ml-score-source').value.trim(),out=$('#ml-score-output');
      if(!cid)return;
      runBtn.disabled=true;out.textContent='Đang trích xuất flow, tính xác suất hiệu chỉnh và TreeSHAP…';
      try{
        const res=await api('/api/ml-score-capture',{method:'POST',body:JSON.stringify({capture_id:cid,source_ip:src})});
        if(!out.isConnected)return;
        const wRows=res.workloads.map(w=>{
          const top=w.top_shap.slice(0,3).map(t=>`${esc(t.feature)} (${t.contribution>=0?'+':''}${t.contribution.toFixed(2)})`).join(', ');
          return `<tr><td class="mono">${esc(w.source_ip)} → ${esc(w.target_ip)}</td><td>${w.flow_count}</td><td>${w.max_flow_score.toFixed(3)}</td><td>${w.aggregated_score.toFixed(3)}</td><td><strong>${percent2(w.calibrated_probability)}</strong></td><td>${w.predicted?'<span class="badge high">Positive</span>':'<span class="badge low">Benign</span>'}</td><td><small>${top}</small></td></tr>`;
        }).join('');
        out.innerHTML=`<p class="notice">${esc(res.capture_label)} · ${res.packet_count} frame · ${res.total_flows} flow · ${res.workload_count} workload · Model ${esc(res.model)} (${esc(res.aggregation)} + ${esc(res.calibrator)}, ngưỡng ${res.threshold}).</p>${wRows?`<div class="table-wrap"><table><thead><tr><th>Nguồn → Đích</th><th>Flows</th><th>Max</th><th>Gộp</th><th>Xác suất hiệu chỉnh</th><th>Dự đoán</th><th>Top TreeSHAP</th></tr></thead><tbody>${wRows}</tbody></table></div>`:'<p class="muted">Không có workload IPv4 phù hợp với bộ lọc.</p>'}<details><summary>SHA-256 PCAP &amp; Model</summary><pre>PCAP:  ${esc(res.capture_sha256)}\nModel: ${esc(res.model_sha256)}</pre></details>`;
      }catch(err){if(out.isConnected)out.textContent=err.message;}
      finally{if(runBtn.isConnected)runBtn.disabled=false;}
    });
  }
}
function chart(points) {
  if(!points.length)return empty('Chưa có lưu lượng cảnh báo');
  const t0=new Date(points[0].timestamp).getTime(),t1=new Date(points.at(-1).timestamp).getTime();
  const buckets=Array.from({length:30},(_,i)=>({count:0}));
  points.forEach(p=>{const idx=t0===t1 ? 15 : Math.min(29,Math.floor((new Date(p.timestamp)-t0)/(t1-t0)*29));buckets[idx].count+=p.count;});
  const peak=Math.max(...buckets.map(p=>p.count),1),coords=buckets.map((p,i)=>`${i/29*700},${160-p.count/peak*135}`).join(' ');
  return `<div class="panel-body"><svg class="chart" viewBox="0 0 700 180" role="img" aria-label="Số cảnh báo theo thời gian"><path class="chart-grid" d="M0 25H700 M0 70H700 M0 115H700 M0 160H700"/><polygon points="0,180 ${coords} 700,180" fill="#86e6bf" fill-opacity=".09"/><polyline points="${coords}" stroke="#86e6bf" stroke-width="2.5" fill="none"/><text x="3" y="18" fill="#96a5bb" font-size="10">Đỉnh: ${peak} cảnh báo</text></svg><div class="chart-labels"><span>${time(points[0].timestamp)}</span><span>${time(points.at(-1).timestamp)}</span></div></div>`;
}
function alertTable(rows, limit=state.pageSize) {
  if(!rows.length)return empty('Không có cảnh báo phù hợp');
  return `<div class="table-wrap"><table><thead><tr><th>Thời gian</th><th>Cảnh báo</th><th>Nguồn</th><th>Đích / cổng</th><th>Mức rule</th><th></th></tr></thead><tbody>${rows.slice(0,limit).map(a=>`<tr><td class="mono">${time(a.timestamp)}</td><td><span class="message">${esc(a.title)}</span><br><small class="mono">${esc(a.rule)} · ${esc(a.proto)}</small></td><td class="mono">${esc(a.src_ip)}</td><td class="mono">${esc(a.dst_ip)}:${esc(a.dst_port)}</td><td>${severity(a.severity)}</td><td><button class="link-button" data-alert="${a.id}">Chi tiết</button></td></tr>`).join('')}</tbody></table></div>`;
}
function datasetQuery(includeRange=false) {
  const params=new URLSearchParams({dataset:state.dataset});
  if(includeRange){if(state.start)params.set('start',state.start);if(state.end)params.set('end',state.end);}
  return params.toString();
}
function incidentTable(rows,limit=state.pageSize) {
  if(!rows.length)return empty('Chưa có hồ sơ phù hợp');
  return `<div class="table-wrap"><table><thead><tr><th>Hồ sơ</th><th>Nguồn</th><th>Cảnh báo</th><th>Mức rule</th><th>Trạng thái</th><th></th></tr></thead><tbody>${rows.slice(0,limit).map(i=>`<tr><td><span class="message">${esc(i.title)}</span><br><small class="mono">${time(i.first_seen)} – ${time(i.last_seen)}</small></td><td class="mono">${esc(i.src_ip)}</td><td>${i.alert_count}</td><td>${severity(i.severity)}</td><td>${statusBadge(i.status)}</td><td><button class="link-button" data-incident="${esc(i.id)}">Xem xét</button></td></tr>`).join('')}</tbody></table></div>`;
}
function filters(incident=false) {
  return `<div class="toolbar"><input id="search" aria-label="Tìm kiếm cảnh báo" placeholder="Tìm IP, SID, thông điệp…" value="${esc(state.filter)}"><select id="filter-severity" aria-label="Lọc mức rule"><option value="all">Mọi mức rule</option>${['high','medium','low'].map(v=>`<option value="${v}" ${v===state.severity?'selected':''}>${{high:'Cao',medium:'Vừa',low:'Thấp'}[v]}</option>`).join('')}</select><select id="filter-category" aria-label="Lọc loại"><option value="all">Mọi loại</option>${Object.entries(names).map(([k,v])=>`<option value="${k}" ${k===state.category?'selected':''}>${v}</option>`).join('')}</select>${incident?`<select id="filter-review" aria-label="Lọc trạng thái"><option value="all">Mọi trạng thái</option>${Object.entries(statuses).map(([k,v])=>`<option value="${k}" ${k===state.review?'selected':''}>${v}</option>`).join('')}</select>`:''}<a class="button secondary" href="/api/export.csv?${datasetQuery(true)}">Xuất CSV</a></div><div id="filtered-table"></div>`;
}
async function updateTable() {
  const exportLink=$('.toolbar a[href^="/api/export.csv"]');
  if(exportLink)exportLink.href=`/api/export.csv?${datasetQuery(true)}`;
  if(state.page==='alerts') {
    const request=++state.alertRequest;
    const table=$('#filtered-table');
    if(!table)return;
    if(!table.innerHTML)table.textContent='Đang tải cảnh báo…';
    const params=new URLSearchParams(datasetQuery(true));
    params.set('search',state.filter);params.set('severity',state.severity);params.set('category',state.category);
    params.set('limit','50');params.set('offset',String(state.alertOffset));
    try {
      const data=await api(`/api/alerts?${params}`);
      if(request!==state.alertRequest||state.page!=='alerts'||!table.isConnected||data.dataset!==state.dataset)return;
      if(data.offset>=data.total&&data.offset>0){state.alertOffset=Math.max(0,Math.floor((data.total-1)/50)*50);return updateTable();}
      state.alertRows=data.alerts;
      table.innerHTML=panel(`${data.total} cảnh báo`,alertTable(data.alerts,50),`<small>${data.total?data.offset+1:0}–${data.offset+data.alerts.length} / ${data.total}</small>`)+`<div class="heading-actions"><button class="button secondary" data-alert-page="prev" ${data.offset===0?'disabled':''}>Trang trước</button><button class="button secondary" data-alert-page="next" ${data.offset+data.alerts.length>=data.total?'disabled':''}>Trang sau</button></div>`;
    } catch(error){if(request===state.alertRequest&&table.isConnected)table.textContent=error.message;}
    return;
  }
  const isIncident=state.page==='incidents';let rows=state.snapshot[isIncident?'incidents':'alerts'];
  const search=state.filter.toLocaleLowerCase();
  rows=rows.filter(r=>(!search||[r.src_ip,r.dst_ip,r.title,r.message,r.rule,r.id].some(v=>String(v??'').toLocaleLowerCase().includes(search))) && (state.severity==='all'||r.severity===state.severity) && (state.category==='all'||r.category===state.category) && (!isIncident||state.review==='all'||r.status===state.review));
  $('#filtered-table').innerHTML=panel(`${rows.length} ${isIncident?'hồ sơ':'cảnh báo'}`,isIncident?incidentTable(rows):alertTable(rows),`<small>Hiển thị ${Math.min(rows.length,state.pageSize)} / ${rows.length}</small>`)+(rows.length>state.pageSize?'<button id="show-more" class="button secondary">Xem thêm 50</button>':'');
}
async function renderPage() {
  const requestedPage=state.page,requestedDataset=state.dataset;
  const [title,subtitle]=pages[state.page];$('#page-title').textContent=title;$('#page-subtitle').textContent=subtitle;$('#breadcrumb').textContent=title;
  document.querySelectorAll('.nav').forEach(n=>n.classList.toggle('active',n.dataset.page===state.page));
  const data=state.snapshot;if(!data)return;
  displayProvenance(data);
  if(state.page==='overview') {
    const cards=[['Tổng cảnh báo',data.stats.alerts,'Sự kiện được lưu trong dataset','≋'],['Hồ sơ xem xét',data.stats.incidents,'Nhóm theo cửa sổ 60 giây','▣'],['Hồ sơ mức cao',data.stats.high,'Mức rule, cần người phân tích xác minh','△'],['IP nguồn',data.stats.sources,`${data.stats.reviewed} hồ sơ đã được xem xét`,'◎']];
    const max=Math.max(...data.categories.map(c=>c.count),1);
    $('#content').innerHTML=`<div class="stats">${cards.map(([label,value,note,icon],i)=>`<section class="stat"><div class="stat-top"><span>${label}</span><span class="stat-icon">${icon}</span></div><strong class="${i===2?'warm':''}">${value}</strong><small>${note}</small></section>`).join('')}</div><div class="charts">${panel('Diễn biến cảnh báo',chart(data.timeline),'<small>Theo thời gian ghi nhận</small>')}${panel('Phân bố loại cảnh báo',`<div class="panel-body">${data.categories.length?data.categories.map(c=>`<div class="bar-item"><div class="bar-caption"><span>${esc(names[c.category]||c.category)}</span><span>${c.count}</span></div><div class="bar-track"><div class="bar-fill" style="width:${Math.round(c.count/max*100)}%"></div></div></div>`).join(''):empty('Chưa có dữ liệu')}</div>`)}</div>${panel('Hồ sơ cần xem xét',incidentTable(data.incidents.filter(i=>i.status==='new').slice(0,5)), '<button class="link-button" data-goto="incidents">Xem tất cả</button>')}${panel('Cảnh báo gần nhất',alertTable(data.alerts,6),'<button class="link-button" data-goto="alerts">Xem tất cả</button>')}`;
  } else if(state.page==='alerts'||state.page==='incidents') {
    $('#content').innerHTML=filters(state.page==='incidents');
    $('#search').addEventListener('input',e=>{state.filter=e.target.value;state.pageSize=50;state.alertOffset=0;updateTable();});
    for(const [id,key] of [['filter-severity','severity'],['filter-category','category'],['filter-review','review']]){const el=$(`#${id}`);if(el)el.addEventListener('change',e=>{state[key]=e.target.value;state.pageSize=50;state.alertOffset=0;updateTable();});}
    await updateTable();
  } else if(state.page==='ml') {
    $('#content').innerHTML=empty('Đang đọc kết quả ML','Đối chiếu báo cáo huấn luyện và kết quả PCAP đã lưu.');
    const [result,enhanced,adaptation,calibration,captures,catCi]=await Promise.all([api('/api/ml-experiment'),api('/api/ml-enhanced'),api('/api/ml-adaptation'),api('/api/ml-calibration'),api('/api/ml-captures'),api('/api/category-ci')]);
    if(state.page===requestedPage){renderMl(result);renderEnhanced(enhanced);renderAdaptation(adaptation);renderCalibration(calibration,captures);renderCiSummary(catCi);}
  } else if(state.page==='evaluation') {
    const m=await api(`/api/evaluation?dataset=${encodeURIComponent(state.dataset)}`);
    if(state.page!==requestedPage||state.dataset!==requestedDataset)return;
    $('#content').innerHTML=`<div class="notice">${m.synthetic?'Các lượt thử bên dưới là fixture mô phỏng để kiểm tra giao diện và công thức. Chưa phải kết quả thực nghiệm Snort.':'Nhãn và kết quả do người nhập cung cấp. Hãy dùng các lượt thử độc lập với dữ liệu tinh chỉnh rule.'}<br>${esc(m.unit)}</div>${m.warning?`<p class="muted">${esc(m.warning)}</p>`:''}<div class="eval-cards">${m.configs.map(c=>`<section class="eval-card"><h3>${esc(c.config)} <small class="muted">· ${c.n} lượt thử</small></h3><div class="confusion">${['tp','fp','tn','fn'].map(k=>`<div>${k.toUpperCase()}<strong>${c[k]}</strong></div>`).join('')}</div><div class="metrics">${[['Precision',c.precision],['Recall',c.recall],['F1',c.f1],['FPR',c.fpr]].map(([k,v])=>`<div>${k}<strong>${percent(v)}</strong></div>`).join('')}</div></section>`).join('')}</div>${!m.configs.length?empty('Chưa có lượt thử có nhãn','Nhập CSV config,run_id,scenario,label,predicted để tính chỉ số.'):''}<div class="notice" style="margin-top:22px">Precision = TP/(TP+FP) · Recall = TP/(TP+FN) · FPR = FP/(FP+TN).<br>Dấu “—” nghĩa là mẫu số bằng 0. Chỉ so sánh trực tiếp các cấu hình trên cùng lượt thử và nhãn.</div><a class="button secondary" href="/samples/evaluation-template.csv" download>Tải CSV mẫu</a>`;
    const cis=m.confidence_intervals||[];
    if(cis.length){const ciMap=Object.fromEntries(cis.map(x=>[x.config,x]));const ciRows=m.configs.map(c=>{const x=ciMap[c.config]||{};return `<tr><td>${esc(c.config)}</td><td>${c.n}</td><td>${ciText(c.precision,x.precision_ci)}</td><td>${ciText(c.recall,x.recall_ci)}</td><td>${ciText(c.f1,x.f1_ci)}</td><td>${ciText(c.fpr,x.fpr_ci)}</td></tr>`;}).join('');$('#content').insertAdjacentHTML('beforeend',panel('Khoảng tin cậy 95% (Wilson / Bootstrap)',`<div class="panel-body"><p class="muted">Wilson 95% cho Precision/Recall/FPR; Bootstrap 95% (2.000 lượt, seed 42) cho F1. Mẫu nhỏ cho khoảng tin cậy rộng.</p><div class="table-wrap evaluation-table"><table><thead><tr><th>Cấu hình</th><th>n</th><th>Precision [CI]</th><th>Recall [CI]</th><th>F1 [CI]</th><th>FPR [CI]</th></tr></thead><tbody>${ciRows}</tbody></table></div></div>`));}
    if((m.categories||[]).length)$('#content').insertAdjacentHTML('beforeend',renderCategoryTable(m.categories));
    const scenarios=m.scenarios||[];
    if(m.experiment){const e=m.experiment;$('#content').insertAdjacentHTML('beforeend',panel('Thực nghiệm Snort A/B/C đã lưu',`<div class="panel-body"><p>${e.calibration_trials} lượt hiệu chỉnh · ${e.trials_per_config} lượt holdout mỗi cấu hình · C: ${esc(e.selected)}</p><p class="muted">Thời gian từ frame đầu tới alert đầu tiên trên các lượt TP, dựa trên timestamp PCAP tổng hợp. Các cấu hình có tập TP khác nhau; số này không đo thời gian xử lý của hệ thống.</p><div class="table-wrap"><table><thead><tr><th>Cấu hình</th><th>TP được đo</th><th>Trung vị (s)</th><th>Min (s)</th><th>Max (s)</th></tr></thead><tbody>${e.detection_latency.map(r=>`<tr><td>${esc(r.config)}</td><td>${r.detected_positives}</td><td>${r.median_seconds??'—'}</td><td>${r.min_seconds??'—'}</td><td>${r.max_seconds??'—'}</td></tr>`).join('')}</tbody></table></div></div>`));}
    if(m.mixed_experiment){const e=m.mixed_experiment,r=e.resources,c=e.coverage;$('#content').insertAdjacentHTML('beforeend',panel('Mixed-live · tài nguyên Snort C',`<div class="panel-body"><p class="muted">Lưu lượng kiểm soát trong Docker bridge nội bộ · ${esc(e.verified_utc)} UTC. Mỗi nguồn là một lượt có nhãn. B/C replay đọc cùng PCAP đã lọc; C_live chạy trên interface.</p><div class="detail-grid mixed-resource">${[['Nguồn hoạt động chồng lấn',r.max_concurrent_clients],['Frame thu được',c.packets],['Thời gian workload',`${r.workload_seconds} s`],['Tốc độ frame capture',`${c.captured_frames_per_second} frame/s`],['CPU trung bình một lõi',`${r.mean_cpu_percent_one_core}%`],['RSS đỉnh Snort',`${r.peak_rss_mib} MiB`]].map(([k,v])=>`<div><small>${esc(k)}</small><strong>${esc(v)}</strong></div>`).join('')}</div><p class="muted">${r.sample_count} mẫu CPU/RSS từ tiến trình Snort, trong ${r.sampled_seconds} s bao quanh workload. Tốc độ frame mô tả traffic thu được ở lần chạy này; công suất cực đại chưa được đo.</p><p class="notice">Chẩn đoán quét chậm (${e.diagnostic.packets} frame tách từ cùng PCAP): replay hỗn hợp ${e.diagnostic.mixed_replay_detected?'có cảnh báo':'bỏ sót'}, replay riêng ${e.diagnostic.isolated_replay_detected?'có cảnh báo':'bỏ sót'}. Phép chẩn đoán này nằm ngoài confusion matrix.</p><div class="table-wrap"><table><thead><tr><th>Cấu hình</th><th>Alert tổng</th><th>Alert nguồn lab</th></tr></thead><tbody>${e.configs.map(row=>`<tr><td>${esc(row.config)}</td><td>${row.alert_count}</td><td>${row.planned_alert_count}</td></tr>`).join('')}</tbody></table></div></div>`));}
    if(scenarios.length)$('#content').insertAdjacentHTML('beforeend',panel('Kết quả theo kịch bản',`<div class="table-wrap evaluation-table"><table><thead><tr><th>Kịch bản</th><th>Cấu hình</th><th>TP</th><th>FP</th><th>TN</th><th>FN</th><th>Recall</th><th>FPR</th></tr></thead><tbody>${scenarios.map(t=>`<tr><td>${esc(t.scenario)}</td><td>${esc(t.config)}</td><td>${t.tp}</td><td>${t.fp}</td><td>${t.tn}</td><td>${t.fn}</td><td>${percent(t.recall)}</td><td>${percent(t.fpr)}</td></tr>`).join('')}</tbody></table></div>`));
    const table=`<div class="table-wrap evaluation-table"><table><thead><tr><th>Cấu hình</th><th>Lượt thử</th><th>Kịch bản</th><th>Nhãn thật</th><th>Phát hiện</th><th>Kết quả</th></tr></thead><tbody>${(m.trials||[]).slice(0,200).map(t=>`<tr><td>${esc(t.config)}</td><td class="mono">${esc(t.run_id)}</td><td>${esc(t.scenario)}</td><td>${t.label}</td><td>${t.predicted}</td><td>${t.label?(t.predicted?'TP':'FN'):(t.predicted?'FP':'TN')}</td></tr>`).join('')}</tbody></table></div>`;
    $('#content').insertAdjacentHTML('beforeend',`<div class="heading-actions" style="margin:20px 0"><a class="button secondary" href="/api/evaluation.csv?dataset=${encodeURIComponent(state.dataset)}">Xuất CSV lượt thử</a></div>`+panel('Các lượt thử và ground truth',m.trials?.length?table:empty('Chưa có lượt thử')));
  } else if(state.page==='sources') {
    const history=data.imports.map(r=>{let details={};try{details=JSON.parse(r.details||'{}');}catch{}return `<tr><td>${fullTime(r.imported_at)}</td><td>${esc(r.kind)}</td><td>${r.accepted} / ${r.duplicates} / ${r.rejected}</td><td>${esc(details.year??'—')} ${esc(details.offset??'')}</td><td class="mono" title="${esc(r.sha256)}">${esc(r.sha256.slice(0,16))}…</td><td><button class="link-button" data-import="${r.id}">Chi tiết</button></td></tr>`;}).join('');
    const audit=(data.review_history||[]).map(r=>`<tr><td>${fullTime(r.created_at)}</td><td class="mono">${esc(r.incident_id)}</td><td>${esc(statuses[r.previous_status])} → ${esc(statuses[r.status])}</td><td>${esc(r.note)}</td></tr>`).join('');
    $('#content').innerHTML=panel('20 lần nhập gần nhất',history?`<div class="table-wrap"><table><thead><tr><th>Thời gian</th><th>Loại</th><th>Nhận / Trùng / Lỗi</th><th>Năm / offset</th><th>SHA-256 input</th><th></th></tr></thead><tbody>${history}</tbody></table></div>`:empty('Chưa có lịch sử nhập'))+panel('Audit nhận xét',audit?`<div class="table-wrap"><table><thead><tr><th>Thời gian</th><th>Hồ sơ</th><th>Thay đổi</th><th>Ghi chú</th></tr></thead><tbody>${audit}</tbody></table></div>`:empty('Chưa có thay đổi nhận xét'));
  } else {
    const result=await api('/api/rules');
    if(state.page!==requestedPage||state.dataset!==requestedDataset)return;
    $('#content').innerHTML=`<div class="notice">Bản core chạy local. API hoạt động không có nghĩa Snort đang chạy. Rule chỉ phát hiện điều kiện khớp; mọi kết luận cần đối chiếu bằng chứng.</div><div class="card-grid">${result.rules.map(r=>`<article class="rule-card"><small>SID ${r.sid}</small><h3>${esc(r.title)}</h3>${severity(r.severity)}<p>${esc(r.explanation)}</p></article>`).join('')}</div><section class="panel" style="margin-top:22px"><div class="panel-header"><h2>Chạy lab</h2><small>Không cần Internet sau khi chuẩn bị công cụ</small></div><div class="panel-body"><div class="step"><b>1</b><p><strong>Kiểm tra cấu hình</strong>Snort 3 đọc sensor/snort.lua và sensor/local.rules; kiểm tra bằng -T trước khi chạy.</p></div><div class="step"><b>2</b><p><strong>Phân tích PCAP offline</strong>make sensor-smoke tạo gói tin tổng hợp và chạy Snort thật bằng container đã ghim digest.</p></div><div class="step"><b>3</b><p><strong>Nhập kết quả</strong>Dùng scripts/import_log.py hoặc nút Nhập dữ liệu. Chọn năm và múi giờ đúng với cảm biến.</p></div><div class="step"><b>4</b><p><strong>Đánh giá A/B/C</strong>make benchmark-abc hiệu chỉnh cấu hình C trên tập calibration rồi đo A/B/C trên tập holdout đã gán nhãn.</p></div><p class="muted">Runbook đầy đủ trong docs/LAB_RUNBOOK.md. Bản live cần cấu hình mạng riêng; phạm vi thử chỉ thuộc lab do nhóm quản lý.</p></div></section>${panel('Bộ rule local (B)',`<div class="panel-body"><pre>${esc(result.text)}</pre></div>`)}`;
    if(result.improved_text)$('#content').insertAdjacentHTML('beforeend',panel('Cấu hình C đã đo',`<div class="panel-body"><p>Port Scan Inspector (GID 122), ngưỡng được chọn từ calibration và signature HTTP query/body.</p><details><summary>Rule C đã chọn</summary><pre>${esc(result.improved_text)}</pre></details><details><summary>Inspector Snort 3</summary><pre>${esc(result.improved_config)}</pre></details></div>`));
  }
}
function navigate(page) {state.page=page;state.activeIncident='';state.filter='';state.severity='all';state.category='all';state.review='all';state.pageSize=50;state.alertOffset=0;state.alertRequest++;if(state.snapshotCompact&&page!=='alerts'){$('#content').replaceChildren();load();}else renderPage().catch(showError);}
function showAlert(id) {
  const a=(state.page==='alerts'?state.alertRows:state.snapshot.alerts).find(a=>a.id===Number(id));if(!a)return;
  const back=state.activeIncident?`<button class="link-button" data-back-incident="${esc(state.activeIncident)}">← Trở lại hồ sơ</button>`:'';
  $('#detail-content').innerHTML=`<div class="modal-heading"><div>${back}<p class="eyebrow">RAW EVENT</p><h2>${esc(a.title)}</h2></div><button class="icon-button" data-close="detail-dialog" aria-label="Đóng">×</button></div>${severity(a.severity)}<p class="muted">${esc(a.explanation)}</p><div class="detail-grid">${[['Thời gian',fullTime(a.timestamp)],['Nguồn dữ liệu',a.origin],['Nguồn',`${a.src_ip}:${a.src_port}`],['Đích',`${a.dst_ip}:${a.dst_port}`],['Rule',a.rule],['Hành động ghi trong log',a.action]].map(([k,v])=>`<div><small>${k}</small><strong>${esc(v)}</strong></div>`).join('')}</div><p class="muted">SHA-256 sự kiện chuẩn hóa</p><pre>${esc(a.fingerprint)}</pre><details><summary>Raw JSON từ nguồn</summary><pre>${esc(JSON.stringify(a.raw,null,2))}</pre></details>`;
  $('#detail-content').insertAdjacentHTML('beforeend',`<section class="packet-section"><h3>Đối chiếu PCAP</h3><button class="button secondary" data-packets="${a.id}">Xem gói tin liên quan</button><div class="packet-result" aria-live="polite"></div></section>`);
  if(!$('#detail-dialog').open)$('#detail-dialog').showModal();
}
async function showPackets(button) {
  const result=$('.packet-result',button.parentElement);
  button.disabled=true;
  result.textContent='Đang kiểm tra PCAP đã lưu…';
  try {
    const data=await api(`/api/alerts/${button.dataset.packets}/packets?dataset=${encodeURIComponent(state.dataset)}`);
    if(!result.isConnected)return;
    if(data.status==='unavailable'){result.textContent=data.note;return;}
    const s=data.stats;
    const status={matched:'Khớp số frame, tuple và thời gian',candidates:'Gói ứng viên theo tuple và thời gian',context_only:'Có ngữ cảnh, chưa tìm được frame khớp'}[data.status];
    const table=rows=>`<div class="table-wrap"><table><thead><tr><th>Frame</th><th>UTC</th><th>Nguồn → đích</th><th>TCP flags / ICMP</th><th>HTTP</th></tr></thead><tbody>${rows.map(p=>`<tr><td>${p.number}</td><td class="mono">${esc(p.timestamp)}</td><td>${esc(p.src_ip)}:${p.src_port} → ${esc(p.dst_ip)}:${p.dst_port}</td><td>${esc(p.flags.join(' ')||(p.icmp_type??'—'))}</td><td class="packet-http">${esc(p.http_line||'—')}</td></tr>`).join('')}</tbody></table></div>`;
    const peak=Math.max(1,...data.timeline.map(t=>t.count));
    result.innerHTML=`<p class="notice">${esc(status)} · ${esc(data.capture)}<br>${data.origin==='operator_registered'?'PCAP do người vận hành đăng ký.':'PCAP thực nghiệm đã lưu.'} · ${data.packet_count} frame · ${data.decoded_ipv4_packets} frame IPv4 đã phân tích.<br>${esc(data.note)}</p><div class="detail-grid">${[['Snort pkt_num',data.snort_packet_number??'—'],['Gói từ nguồn trong 10 giây',s.outgoing_10s],['Cổng đích khác nhau',s.distinct_destination_ports],['Lượt SYN quan sát',s.syn_attempts],['Handshake hoàn tất',s.completed_handshakes],['Tỷ lệ hoàn tất',percent(s.completion_ratio)],['RST trước hoàn tất',s.reset_attempts],['Chưa xác định',s.unresolved_attempts]].map(([k,v])=>`<div><small>${esc(k)}</small><strong>${esc(v)}</strong></div>`).join('')}</div><h4>Gói đi theo từng giây trước cảnh báo</h4><div class="packet-timeline">${data.timeline.map(t=>`<div title="${t.second} s: ${t.count} gói"><span>${t.count}</span><i style="height:${Math.max(2,t.count/peak*55)}px"></i><small>${t.second}s</small></div>`).join('')}</div><h4>Frame ứng viên (${data.candidates.length})</h4>${data.candidates.length?table(data.candidates):'<p class="muted">Không có frame cùng tuple trong ±20 ms.</p>'}<h4>Luồng hai chiều (${data.related.length}/${data.related_total})</h4>${data.related.length?table(data.related):'<p class="muted">Không có frame đã giải mã thuộc luồng.</p>'}<details><summary>SHA-256 PCAP</summary><pre>${esc(data.pcap_sha256)}</pre></details>`;
  } catch(error){if(result.isConnected)result.textContent=error.message;}
  finally{button.disabled=false;}
}
function showIncident(id) {
  const i=state.snapshot.incidents.find(i=>i.id===id);if(!i)return;
  state.activeIncident=i.id;
  $('#detail-content').innerHTML=`<div class="modal-heading"><div><p class="eyebrow">REVIEW WORKSPACE</p><h2>${esc(i.title)}</h2></div><button class="icon-button" data-close="detail-dialog" aria-label="Đóng">×</button></div><p class="muted">${esc(i.explanation)}</p><div class="detail-grid">${[['Nguồn',i.src_ip],['Đích',i.dst_ip],['Số cảnh báo',i.alert_count],['Cổng đích',i.ports.join(', ')],['Bắt đầu',fullTime(i.first_seen)],['Kết thúc',fullTime(i.last_seen)]].map(([k,v])=>`<div><small>${k}</small><strong>${esc(v)}</strong></div>`).join('')}</div><div class="notice">${esc(i.evidence_level)}. Nhóm theo cửa sổ cố định ${i.window_seconds} giây; chưa xác nhận cùng một hành vi hay khai thác thành công.</div>${panel('Cảnh báo thuộc hồ sơ',alertTable(i.alerts,50))}<form id="review-form" data-id="${esc(i.id)}"><label>Trạng thái<select id="review-status">${Object.entries(statuses).map(([k,v])=>`<option value="${k}" ${i.status===k?'selected':''}>${v}</option>`).join('')}</select></label><label style="margin-top:15px">Ghi chú phân tích<textarea id="review-note" rows="3" maxlength="2000">${esc(i.note)}</textarea></label><div class="modal-footer"><a class="button secondary" href="/api/evidence/${esc(i.id)}?dataset=${encodeURIComponent(state.dataset)}">Xuất hồ sơ JSON</a><button type="submit" class="button primary">Lưu nhận xét</button></div></form>`;
  $('#review-form').addEventListener('submit',async e=>{e.preventDefault();try{await api(`/api/incidents/${i.id}`,{method:'PATCH',body:JSON.stringify({dataset:state.dataset,status:$('#review-status').value,note:$('#review-note').value})});$('#detail-dialog').close();await load();toast('Đã lưu trạng thái và ghi chú.');}catch(error){toast(error.message);}});
  if(!$('#detail-dialog').open)$('#detail-dialog').showModal();
}
function showImport(id) {
  const item=state.snapshot.imports.find(r=>r.id===Number(id));if(!item)return;
  let details={};try{details=JSON.parse(item.details||'{}');}catch{}
  $('#detail-content').innerHTML=`<div class="modal-heading"><div><p class="eyebrow">IMPORT RECORD</p><h2>${esc(item.kind)} · ${esc(item.dataset)}</h2></div><button class="icon-button" data-close="detail-dialog" aria-label="Đóng">×</button></div><div class="detail-grid">${[['Thời điểm',fullTime(item.imported_at)],['Nhận / trùng / lỗi',`${item.accepted} / ${item.duplicates} / ${item.rejected}`],['Năm khai báo',details.year??'—'],['Offset khai báo',details.offset??'—']].map(([k,v])=>`<div><small>${esc(k)}</small><strong>${esc(v)}</strong></div>`).join('')}</div><p class="muted">SHA-256 input</p><pre>${esc(item.sha256)}</pre>${details.errors?.length?`<h3>Lỗi theo dòng (tối đa 30 lỗi đầu)</h3><pre>${esc(JSON.stringify(details.errors,null,2))}</pre>`:'<p class="muted">Không có lỗi parser được lưu trong bản ghi này.</p>'}<p class="notice">Hash giúp kiểm tra nội dung có thay đổi hay không; tự nó không xác thực người gửi hoặc nguồn log.</p>`;
  if(!$('#detail-dialog').open)$('#detail-dialog').showModal();
}
document.addEventListener('click',e=>{
  const nav=e.target.closest('[data-page]');if(nav)navigate(nav.dataset.page);
  const goto=e.target.closest('[data-goto]');if(goto)navigate(goto.dataset.goto);
  const close=e.target.closest('[data-close]');if(close)$(`#${close.dataset.close}`).close();
  const alert=e.target.closest('[data-alert]');if(alert)showAlert(alert.dataset.alert);
  const packet=e.target.closest('[data-packets]');if(packet)showPackets(packet);
  const incident=e.target.closest('[data-incident]');if(incident)showIncident(incident.dataset.incident);
  const back=e.target.closest('[data-back-incident]');if(back)showIncident(back.dataset.backIncident);
  const imported=e.target.closest('[data-import]');if(imported)showImport(imported.dataset.import);
  if(e.target.closest('#show-more')){state.pageSize+=50;updateTable();}
  const pagination=e.target.closest('[data-alert-page]');if(pagination){state.alertOffset=Math.max(0,state.alertOffset+(pagination.dataset.alertPage==='next'?50:-50));updateTable();}
});
$('#dataset').addEventListener('change',async e=>{state.dataset=e.target.value;state.filter='';state.alertOffset=0;state.alertRequest++;$('#content').replaceChildren();await load();});
$('#refresh').addEventListener('click',()=>load());
$('#open-history').addEventListener('click',()=>navigate('sources'));
$('#apply-range').addEventListener('click',()=>{const start=$('#range-start').value,end=$('#range-end').value;if(start&&end&&start>end){showError(new Error('Thời điểm bắt đầu phải trước kết thúc.'));return;}state.start=start?new Date(start).toISOString():'';state.end=end?new Date(end).toISOString():'';state.alertOffset=0;state.alertRequest++;load();});
$('#clear-range').addEventListener('click',()=>{state.start='';state.end='';state.alertOffset=0;state.alertRequest++;$('#range-start').value='';$('#range-end').value='';load();});
$('#open-import').addEventListener('click',()=>{$('#import-dataset').value=state.dataset==='demo'?'lab':state.dataset;$('#import-result').textContent='';$('#import-dialog').showModal();});
$('#import-file').addEventListener('change',async e=>{const file=e.target.files[0];if(!file)return;if(file.size>5_000_000){toast('File vượt 5 MB; chia nhỏ file trước khi nhập.');e.target.value='';return;}$('#import-text').value=await file.text();});
$('#import-form').addEventListener('submit',async e=>{
  e.preventDefault();$('#import-submit').disabled=true;
  try{const dataset=$('#import-dataset').value;const result=await api('/api/import',{method:'POST',body:JSON.stringify({dataset,kind:$('#import-kind').value,text:$('#import-text').value,year:Number($('#import-year').value),offset:$('#import-offset').value})});$('#import-result').className='result-good';$('#import-result').textContent=`Nhận ${result.accepted} · Trùng ${result.duplicates} · Lỗi ${result.rejected}${result.errors.length?' · '+result.errors.map(e=>`dòng ${e.line}: ${e.message}`).join('; '):''}`;state.dataset=dataset;await load();toast('Đã xử lý dữ liệu. Xem số dòng lỗi trước khi đóng.');}
  catch(error){$('#import-result').className='result-error';$('#import-result').textContent=error.message;}
  finally{$('#import-submit').disabled=false;}
});
load();
timer=setInterval(()=>{if(!document.hidden&&!$('#detail-dialog').open&&!$('#import-dialog').open)load();},10000);
