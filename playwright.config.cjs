const {defineConfig} = require('@playwright/test');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const cache=path.join(os.homedir(),'.cache/ms-playwright');
const candidates=fs.existsSync(cache)?fs.readdirSync(cache).filter(n=>/^chromium-\d+$/.test(n)).sort((a,b)=>Number(b.split('-')[1])-Number(a.split('-')[1])).map(n=>path.join(cache,n,'chrome-linux64/chrome')):[];
const executable=process.env.SENTINEL_CHROMIUM_PATH||candidates.find(p=>fs.existsSync(p));
module.exports=defineConfig({
  testDir:'tests/browser',timeout:45000,workers:1,fullyParallel:false,
  outputDir:'output/browser-results',reporter:[['list'],['json',{outputFile:'output/browser-results.json'}]],
  use:{baseURL:'http://127.0.0.1:8766',headless:true,acceptDownloads:true,trace:'retain-on-failure',
       launchOptions:executable?{executablePath:executable}:{}},
  projects:[{name:'desktop',use:{viewport:{width:1440,height:1000}}},{name:'mobile',use:{viewport:{width:390,height:844},isMobile:true,hasTouch:true}}],
  webServer:{command:'.venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8766',url:'http://127.0.0.1:8766/api/health',reuseExistingServer:false,env:{SENTINEL_DB:'output/browser-qa.sqlite3'}},
});
