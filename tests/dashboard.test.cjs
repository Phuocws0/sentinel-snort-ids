// DOM integration tests, not a substitute for visual/native-browser QA.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const {mkdtemp,rm} = require('node:fs/promises');
const {tmpdir} = require('node:os');
const path = require('node:path');
const net = require('node:net');
const {JSDOM,VirtualConsole} = require('jsdom');

async function waitFor(fn,message,ms=6000) {
  const deadline=Date.now()+ms;
  while(Date.now()<deadline){if(await fn())return;await new Promise(r=>setTimeout(r,30));}
  throw new Error(`Timeout: ${message}`);
}
async function freePort(){const s=net.createServer();await new Promise(r=>s.listen(0,'127.0.0.1',r));const p=s.address().port;await new Promise(r=>s.close(r));return p;}

test('dashboard API workflows in DOM emulator', {timeout:30000},async t=>{
  const temp=await mkdtemp(path.join(tmpdir(),'sentinel-ui-'));const port=await freePort();const base=`http://127.0.0.1:${port}`;
  const server=spawn(path.resolve('.venv/bin/python'),['-m','uvicorn','backend.main:app','--host','127.0.0.1','--port',String(port)],{env:{...process.env,SENTINEL_DB:path.join(temp,'test.sqlite3')},stdio:['ignore','pipe','pipe']});
  let output='';server.stdout.on('data',b=>output+=b);server.stderr.on('data',b=>output+=b);
  let dom;const errors=[];
  try {
    await waitFor(async()=>{try{return (await fetch(base+'/api/health')).ok;}catch{return false;}},'server readiness');
    const vc=new VirtualConsole();vc.on('jsdomError',e=>errors.push(e.message));
    dom=await JSDOM.fromURL(base,{resources:'usable',runScripts:'dangerously',pretendToBeVisual:true,virtualConsole:vc,beforeParse(window){
      window.fetch=(url,opts)=>fetch(new URL(url,base),opts);
      window.HTMLDialogElement.prototype.showModal=function(){this.setAttribute('open','');};
      window.HTMLDialogElement.prototype.close=function(){this.removeAttribute('open');};
    }});
    const w=dom.window,d=w.document,$=s=>d.querySelector(s),click=s=>$(s).click();
    const change=(s,value)=>{$(s).value=value;$(s).dispatchEvent(new w.Event('change',{bubbles:true}));};
    await t.test('overview has real API counts and demo label',async()=>{
      await waitFor(()=>$('.stats'),'initial render');assert.match($('#provenance').textContent,/mô phỏng/);
      const snap=await (await fetch(base+'/api/snapshot')).json();assert.equal(Number($('.stat strong').textContent),snap.stats.alerts);
    });
    await t.test('navigation and search filter actual rows',async()=>{
      click('[data-page="alerts"]');await waitFor(()=>$('#search'),'alert table');
      $('#search').value='no-such-ip';$('#search').dispatchEvent(new w.Event('input',{bubbles:true}));
      await waitFor(()=>$('#filtered-table').textContent.includes('Không có cảnh báo'),'server filter');
      assert.match($('#filtered-table').textContent,/Không có cảnh báo/);
      $('#search').value='';$('#search').dispatchEvent(new w.Event('input',{bubbles:true}));
      change('#filter-severity','high');await waitFor(()=>d.querySelectorAll('#filtered-table tbody tr').length>0,'server severity filter');assert.ok(d.querySelectorAll('#filtered-table tbody tr').length>0);
    });
    await t.test('review saves to SQLite through API',async()=>{
      click('[data-page="incidents"]');await waitFor(()=>d.querySelector('[data-incident]'),'incidents');
      click('[data-incident]');const id=$('#review-form').dataset.id;
      $('#review-note').value='DOM integration evidence';$('#review-status').value='investigating';
      $('#review-form').dispatchEvent(new w.Event('submit',{bubbles:true,cancelable:true}));
      await waitFor(()=>!$('#detail-dialog').open,'save review');
      const snap=await(await fetch(base+'/api/snapshot')).json();assert.equal(snap.incidents.find(i=>i.id===id).note,'DOM integration evidence');
    });
    await t.test('import changes dataset and renders untrusted message as text',async()=>{
      await waitFor(()=>!$('#refresh').disabled,'refresh finished');click('#open-import');
      $('#import-dataset').value='ui-test';$('#import-text').value=JSON.stringify({timestamp:'11/30-10:00:00.000000',src_addr:'192.168.56.21',src_port:40000,dst_addr:'192.168.56.20',dst_port:8080,rule:'1:9000001:1',msg:'<img src=x onerror="bad()">',proto:'TCP'});
      $('#import-form').dispatchEvent(new w.Event('submit',{bubbles:true,cancelable:true}));
      await waitFor(()=>$('#import-result').textContent.includes('Nhận 1'),'import response');
      await waitFor(()=>$('#dataset').value==='ui-test','dataset switched');click('[data-close="import-dialog"]');
      click('[data-page="alerts"]');await waitFor(()=>$('#filtered-table tbody tr'),'imported row');
      assert.equal(d.querySelectorAll('#filtered-table img').length,0);assert.match($('#filtered-table').textContent,/<img/);
      assert.match($('#provenance').textContent,/DỮ LIỆU NHẬP/);
    });
    await t.test('evaluation renders metrics, CI 95%, attack categories, and labels synthetic trials',async()=>{
      await waitFor(()=>!$('#refresh').disabled,'refresh finished');change('#dataset','demo');
      await waitFor(()=>$('#provenance').textContent.startsWith('DEMO'),'demo switched');click('[data-page="evaluation"]');
      await waitFor(()=>d.querySelectorAll('.eval-card').length===2,'evaluation');assert.match($('#content').textContent,/fixture mô phỏng/);
      assert.match($('#content').textContent,/Precision/);
      assert.match($('#content').textContent,/Khoảng tin cậy 95%/);
      assert.match($('#content').textContent,/Attack Category/);
    });
    await t.test('ml lab renders category & CI summary with session cluster CI and dataset switching',async()=>{
      click('[data-page="ml"]');
      await waitFor(()=>$('#ml-category-ci')&&$('#cat-ci-dataset'),'ml category ci');
      assert.match($('#cat-ci-body').textContent,/cluster \(3 phiên\)/);
      assert.match($('#cat-ci-body').textContent,/DoS \/ Rate Flood/);
      change('#cat-ci-dataset','ml-calibration-mixed-live');
      await waitFor(()=>$('#cat-ci-body').textContent.includes('Calibrated_Hybrid'),'mixed-live category ci');
      assert.match($('#cat-ci-body').textContent,/Snort_Gate/);
      assert.match($('#cat-ci-body').textContent,/83\.3%/);
    });
    await t.test('rule catalog and lab guide load',async()=>{
      click('[data-page="lab"]');await waitFor(()=>d.querySelectorAll('.rule-card').length===5,'catalog');
      assert.match($('#content').textContent,/1000003/);assert.match($('#content').textContent,/LAB_RUNBOOK/);
    });
    assert.deepEqual(errors,[],`DOM errors: ${errors.join('; ')}`);
  } catch(error){error.message+='\nServer output:\n'+output;throw error;}
  finally{if(dom)dom.window.close();server.kill('SIGTERM');await new Promise(r=>server.once('exit',r));await rm(temp,{recursive:true,force:true});}
});
