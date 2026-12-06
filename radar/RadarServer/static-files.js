"use strict";
const fs = require('fs');
const path = require('path');
const MIME = {
  '.html':'text/html; charset=utf-8', '.js':'application/javascript; charset=utf-8',
  '.css':'text/css; charset=utf-8', '.json':'application/json; charset=utf-8',
  '.png':'image/png', '.webp':'image/webp', '.jpg':'image/jpeg', '.jpeg':'image/jpeg',
  '.svg':'image/svg+xml', '.ico':'image/x-icon', '.woff':'font/woff', '.woff2':'font/woff2',
  '.ttf':'font/ttf', '.otf':'font/otf', '.wasm':'application/wasm',
  '.bin':'application/octet-stream', '.glb':'model/gltf-binary', '.gltf':'model/gltf+json'
};
function createStaticHandler(directory) {
  const root = path.resolve(directory);
  return function serve(res, req) {
    let stopped = false;
    res.onAborted(() => { stopped = true; });
    const head = req.getMethod() === 'head';
    const acceptsHtml = req.getHeader('accept').includes('text/html');
    let url;
    try { url = decodeURIComponent(req.getUrl()); }
    catch { res.writeStatus('400 Bad Request').end('Invalid URL'); return; }
    if (url.includes('\0') || url.includes('\\')) { res.writeStatus('400 Bad Request').end('Invalid path'); return; }
    let file = path.resolve(root, '.' + (url === '/' ? '/index.html' : url));
    if (file !== root && !file.startsWith(root + path.sep)) { res.writeStatus('403 Forbidden').end('Forbidden'); return; }
    const requestEtag = req.getHeader('if-none-match');
    const finishError = status => {
      if (stopped) return;
      res.cork(() => { res.writeStatus(status).writeHeader('Content-Type','text/plain; charset=utf-8').writeHeader('Cache-Control','no-store'); if(head)res.endWithoutBody(0);else res.end(status); });
    };
    function send(target) {
      fs.stat(target, (error, stat) => {
        if (stopped) return;
        if (error || !stat.isFile()) {
          if (error?.code === 'ENOENT' && acceptsHtml && !path.extname(url) && !/^\/(maps|3D|js|css|img|fonts)(\/|$)/.test(url) && target !== path.join(root,'index.html')) { send(path.join(root,'index.html')); return; }
          finishError(error && !['ENOENT','ENOTDIR'].includes(error.code) ? '500 Internal Server Error' : '404 Not Found'); return;
        }
        const etag = '"' + stat.size.toString(16) + '-' + Math.trunc(stat.mtimeMs).toString(16) + '"';
        const type = MIME[path.extname(target).toLowerCase()] || 'application/octet-stream';
        const cache = /(?:^|[.-])[a-f0-9]{8,64}\.[a-z0-9]+$/i.test(path.basename(target)) ? 'public, max-age=31536000, immutable' : 'no-cache';
        function headers(status) { res.writeStatus(status).writeHeader('Content-Type',type).writeHeader('Cache-Control',cache).writeHeader('ETag',etag).writeHeader('X-Content-Type-Options','nosniff'); }
        if (requestEtag === etag) { res.cork(() => { headers('304 Not Modified');res.endWithoutBody(); }); return; }
        if (head) { res.cork(() => { headers('200 OK');res.endWithoutBody(stat.size); }); return; }
        fs.readFile(target, (error, data) => {
          if (stopped) return;
          if (error) { finishError('500 Internal Server Error'); return; }
          res.cork(() => {
            headers('200 OK');
            // Binary .bin files may themselves contain gzip. Do not set Content-Encoding:
            // the existing radar loader explicitly decompresses these payloads.
            const [ok, done] = res.tryEnd(data, data.byteLength);
            if (done) { stopped = true; return; }
            res.onWritable(offset => {
              const [writable, ended] = res.tryEnd(data.subarray(offset), data.byteLength);
              if (ended) stopped = true;
              return writable;
            });
          });
        });
      });
    }
    send(file);
  };
}
module.exports = { createStaticHandler };
