export function connectLive(){const ws=new WebSocket(`${location.protocol==='https:'?'wss':'ws'}://${location.host}/ws/live`);ws.onclose=()=>setTimeout(connectLive,2000);return ws}
