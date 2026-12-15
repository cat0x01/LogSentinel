class WebSocketManager:
    def __init__(self):self.clients=set()
    async def broadcast(self,message):
        stale=[]
        for ws in self.clients:
            try:await ws.send_json(message)
            except Exception:stale.append(ws)
        for ws in stale:self.clients.discard(ws)
