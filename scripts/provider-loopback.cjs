// This upstream Node server does not expose a listen-host option.
// Bind all TCP servers to IPv4 loopback and reject nonlocal client destinations.
'use strict';
const net = require('node:net');
const listen = net.Server.prototype.listen;
net.Server.prototype.listen = function (first, ...args) {
  if (typeof first === 'object' && first && 'port' in first) {
    return listen.call(this, {...first,host:'127.0.0.1'},...args);
  }
  if (typeof first !== 'number' && !/^\d+$/.test(String(first))) throw Error('TCP port required');
  if (typeof args[0] === 'string') args.shift();
  return listen.call(this,Number(first),'127.0.0.1',...args);
};
const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  const options = Array.isArray(args[0]) ? args[0][0] : args[0];
  const host = typeof options === 'object' ? options.host : args[1];
  if (host !== '127.0.0.1' && host !== 'localhost' && host !== '::1') throw Error('Loopback required');
  return connect.apply(this,args);
};
