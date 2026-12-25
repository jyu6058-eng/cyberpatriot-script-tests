const { chromium } = require('playwright');
(async () => {
  const b = await chromium.launch();
  const p = await b.newPage();
  await p.goto('file://' + __dirname + '/checklist.html');
  await p.emulateMedia({ media: 'print' });
  await p.setViewportSize({ width: Math.round((8.5 - 0.72) * 96), height: Math.round((11 - 0.64) * 96) });
  await p.evaluate(() => document.fonts.ready);
  const r = await p.evaluate(() => {
    const cols = [...document.querySelectorAll('.col')].map(c => Math.round(c.getBoundingClientRect().bottom));
    return { pageW: innerWidth, contentW: document.documentElement.scrollWidth, colBottoms: cols, footerTop: Math.round(document.querySelector('footer').getBoundingClientRect().top), pageH: innerHeight };
  });
  console.log(JSON.stringify(r), r.contentW > r.pageW ? 'TOO WIDE (would be shrunk)' : 'width ok', Math.max(...r.colBottoms) > r.footerTop ? 'TOO TALL (overlaps footer)' : 'height ok');
  await p.pdf({ path: 'CyberPatriot-Windows-Checklist.pdf', format: 'Letter', printBackground: true, preferCSSPageSize: true });
  await b.close();
})();
