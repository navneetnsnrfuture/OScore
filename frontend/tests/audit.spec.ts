import {test,expect} from '@playwright/test';
test('audit, evidence, download and history via FastAPI',async({page})=>{
 await page.goto('/');
 await expect(page.getByRole('heading',{name:'Check Before You Click.'})).toBeVisible();
 await page.getByLabel('Public website URL').fill('https://example.com/item?color=blue');
 await page.getByRole('button',{name:'Analyze URL'}).click();
 await expect(page.getByRole('heading',{name:'Audit report'})).toBeVisible({timeout:20000});
 await expect(page.getByText('Fixture product').first()).toBeVisible();
 await expect(page.getByText('100% evidence coverage')).toBeVisible();
 await expect(page.getByText('Product structured data',{exact:true})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBeTruthy();
 const [download]=await Promise.all([page.waitForEvent('download'),page.getByRole('button',{name:'Download JSON'}).click()]);
 expect(download.suggestedFilename()).toBe('oscore-report.json');
 expect(await page.evaluate(()=>localStorage.getItem('oscore-history-v1'))).not.toContain('color=blue');
 await page.reload();
 await page.getByRole('button',{name:'https://example.com/[path-redacted]?[query-redacted]'}).click();
 await expect(page.getByRole('heading',{name:'Audit report'})).toBeVisible();
 await page.screenshot({path:'test-results/oscore-'+(page.viewportSize()?.width||0)+'.png',fullPage:true});
});
