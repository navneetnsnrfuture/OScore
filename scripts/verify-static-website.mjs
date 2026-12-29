import assert from 'node:assert/strict';
import {chromium} from '../frontend/node_modules/playwright/index.mjs';
const browser=await chromium.launch({headless:true});
try{
 for(const width of [360,1280]){
  const page=await browser.newPage({viewport:{width,height:920}});
  let requests=[];page.on('request',r=>requests.push(r.url()));
  await page.goto('http://127.0.0.1:8009/');
  assert.equal(await page.locator('h1').innerText(),'Check Before\nYou Click.');
  assert.equal(await page.locator('#url-result').isVisible(),false);
  await page.locator('#url-input').fill('https://example.com/path?color=blue');
  const prior=requests.length;
  await page.locator('#inspect').click();
  assert.ok((await page.locator('#url-result').innerText()).includes('structure parsed'));
  assert.ok(!(await page.locator('#url-result').innerText()).includes('color=blue'));
  await page.locator('#url-input').fill('http://127.1/');
  await page.locator('#inspect').click();
  assert.ok((await page.locator('#url-result').innerText()).includes('carefully'));
  await page.locator('#url-input').fill('https://name:secret@example.com/');
  await page.locator('#inspect').click();
  assert.equal(await page.locator('#url-input').inputValue(),'');
  assert.ok((await page.locator('#url-result').innerText()).includes('blocked'));
  await page.locator('#url-input').fill('javascript:alert(1)');
  await page.locator('#inspect').click();
  assert.ok((await page.locator('#url-result').innerText()).includes('Unsupported'));
  const demo={report_version:'1',source:'https://example.com/[path-redacted]',analyzed_at:'2026-12-28T23:00:00Z',category:'product',http:{status:200,redirects:[{source:'https://example.com/',status:200}]},performance:{measurements:{elapsed_ms:1},scope:'Synthetic fixture only'},seo:{title:'<img src=x onerror=alert(1)>',description:'Synthetic demonstration'},products:[{name:'Synthetic Example',offers:[{price:'19',currency:'INR'}]}],score:{version:'1',value:75,confidence_percent:100},checks:[{id:'title',state:'pass',evidence:'Synthetic example',weight:9}],unavailable:['Lighthouse: unavailable']};
  const input=page.locator('#report-file');
  await input.setInputFiles({name:'synthetic.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(demo))});
  await page.locator('#report-output').waitFor({state:'visible'});
  const report=await page.locator('#report-output').innerText();
  assert.ok(report.includes('75 / 100')&&report.includes('Synthetic Example')&&report.includes('Lighthouse: unavailable'));
  assert.equal(await page.locator('#report-output img').count(),0);
  assert.ok(report.includes('<img src=x onerror=alert(1)>'));
  await page.locator('#clear-report').click();
  assert.equal(await page.locator('#report-output').isVisible(),false);
  await input.setInputFiles({name:'invalid.json',mimeType:'application/json',buffer:Buffer.from('{}')});
  await page.waitForFunction(()=>document.querySelector('#report-message').textContent.includes('Invalid'));
  await page.waitForTimeout(200);
  assert.ok(requests.every(u=>u.startsWith('http://127.0.0.1:8009/')));
  assert.equal(requests.length,prior,'No network traffic during URL inspection or local file upload');
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'No horizontal overflow');
  await page.screenshot({path:'oscore-site-'+width+'.png',fullPage:true});
  await page.close();
 }
 console.log('Static OScore: 2 responsive browser tests passed; no network while inspecting or importing; malicious report rendered as inert text.');
}finally{await browser.close();}
