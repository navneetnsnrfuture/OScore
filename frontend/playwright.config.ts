import {defineConfig} from '@playwright/test';
export default defineConfig({testDir:'./tests',use:{baseURL:'http://127.0.0.1:3000'},webServer:{command:'npm run start',url:'http://127.0.0.1:3000',timeout:120000},projects:[{name:'mobile',use:{viewport:{width:360,height:800}}},{name:'desktop',use:{viewport:{width:1280,height:900}}}]});
