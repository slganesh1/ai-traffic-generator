import threading

from orchestrator.session_context import SessionContext

class SessionManager:
    def __init__(self):
        self.sessions = {}
        self.history = []
        self._lock = threading.Lock()

    def create_session(
        self,
        ue_id: str,
        *,
        index: int = 0,
        protocol: str = "",
        target_ip: str = "127.0.0.1",
        config: dict | None = None,
    ) -> dict:
        ctx = SessionContext.create(
            ue_id=ue_id,
            index=index,
            protocol=protocol,
            target_ip=target_ip,
            config=config,
        )
        with self._lock:
            self.sessions[ue_id] = ctx
        return ctx.to_dict()

    def update_state(self, ue_id: str, state: str):
        with self._lock:
            ctx = self.sessions.get(ue_id)
            if ctx:
                ctx.set_state(state)

    def update_context(self, ue_id: str, **fields):
        with self._lock:
            ctx = self.sessions.get(ue_id)
            if ctx:
                ctx.update(**fields)

    def mark(self, ue_id: str, event: str):
        with self._lock:
            ctx = self.sessions.get(ue_id)
            if ctx:
                ctx.mark(event)

    def set_layer(self, ue_id: str, layer: str, **values):
        with self._lock:
            ctx = self.sessions.get(ue_id)
            if ctx:
                ctx.set_layer(layer, **values)

    def set_kpi(self, ue_id: str, name: str, value):
        with self._lock:
            ctx = self.sessions.get(ue_id)
            if ctx:
                ctx.set_kpi(name, value)

    def get_session(self, ue_id: str) -> dict:
        with self._lock:
            ctx = self.sessions.get(ue_id)
            return ctx.to_dict() if ctx else None

    def get_context(self, ue_id: str) -> SessionContext | None:
        with self._lock:
            return self.sessions.get(ue_id)

    def close_session(self, ue_id: str):
        with self._lock:
            if ue_id in self.sessions:
                ctx = self.sessions.pop(ue_id)
                ctx.close()
                self.history.append(ctx)

    def get_all_sessions(self) -> dict:
        with self._lock:
            return {k: v.to_dict() for k, v in self.sessions.items()}

    def get_history(self) -> list:
        with self._lock:
            return [ctx.to_dict() for ctx in self.history]

    def summary(self) -> dict:
        with self._lock:
            return {
                "active": len(self.sessions),
                "closed": len(self.history),
                "total": len(self.sessions) + len(self.history),
            }
