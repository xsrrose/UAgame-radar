
//var args = process.argv.splice(2)

const uWebsocket = require('uWebSockets.js');
const path = require('path');
const { createStaticHandler } = require('./static-files');
const Myapp = uWebsocket.App();
const WebMyapp = uWebsocket.App();

//var WebListenPort=parseInt(args[0]);
//var ListenPort=parseInt(args[1]);
//var AuthIV=args[2];

const WebListenPort=27416;
const ListenPort=27316;
const AuthIV='';

//console.log(args);

function onAbortedOrFinishedResponse(res) {
  //console.log('onAborted');
  res.id = -1;
  res.aborted = true;
}

function parseQuery(query) {
  if (typeof query !== 'string') return {};

  const params = {};
  query.split('&').forEach(pair => {
    if (!pair) return; // 跳过空字符串
    const [k, v = ''] = pair.split('=');
    if (k) {
      try {
        params[k] = decodeURIComponent(v);
      } catch {
        params[k] = v; // 如果解码失败就原样返回
      }
    }
  });
  return params;
}

const webResponse = createStaticHandler(path.join(__dirname, 'www'));

Myapp.ws('/*', {
  idleTimeout: 60,
  maxBackpressure: 1024,
  maxPayloadLength: 1024 * 1024 * 6,
  upgrade: (res, req, context) => { 
    var reqPasd=parseQuery(req.getQuery());
    res.upgrade({
      token: req.getUrl(),
      key: reqPasd.token || req.getQuery(),
      iv:  reqPasd.iv || ''
    },    
      req.getHeader('sec-websocket-key'),
      req.getHeader('sec-websocket-protocol'),
      req.getHeader('sec-websocket-extensions'),
      context);

  },
  open: (ws) => {    
    if (ws.token === "/token") {      
      const count = Myapp.numSubscribers(ws.key);         
        if (count > 20) {
          const ErrorMsg = {    
            ErrorCode:1000,        
            Msg: '连接数已超过最大限制！'
          };
          ws.send(JSON.stringify(ErrorMsg));
          ws.end();
          return;
        };
        ws.subscribe(ws.key);    
      return;
    };
    if (ws.token === "/server") { 
      if(AuthIV && AuthIV != '' && ws.iv != AuthIV)
      {
        ws.send(JSON.stringify({
          ErrorCode: 1001,
          Msg: '拒绝访问：不在服务端白名单中'
        }));
        ws.end();
        return;
      }
      return;
    };
    ws.end();
  },
  message: (ws, message, isBinary) => {   
    Myapp.publish(ws.key, message, isBinary, false);   
  },
  close: (ws, code, message) => {   
  }
}).get('/*', (res, req) => {    
   res.onAborted(() => {
    onAbortedOrFinishedResponse(res);
  });
});
//console.log(ListenPort);
Myapp.listen(ListenPort, (listenSocket) => {
  if (listenSocket) {
    console.log('WebSocket 服务监听端口：',ListenPort);
  }
});

WebMyapp.get('/*', webResponse).head('/*', webResponse);

WebMyapp.listen(WebListenPort, (WebListenPort) => {
  if (WebListenPort) {
    console.log("Web 静态服务初始化完成！");
  }
});



