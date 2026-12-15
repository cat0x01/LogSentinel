import csv,json
from pathlib import Path
from models import Alert,Incident
def export_rows(session,kind,fmt):
    model=Alert if kind=="alerts" else Incident
    rows=session.query(model).order_by(model.id.desc()).all();out=Path("storage/exports");out.mkdir(parents=True,exist_ok=True)
    path=out/f"{kind}.{fmt}";data=[{c.name:getattr(r,c.name) for c in r.__table__.columns} for r in rows]
    if fmt=="json":path.write_text(json.dumps(data,default=str,indent=2))
    else:
        with path.open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=data[0].keys() if data else ["id"]);w.writeheader();w.writerows(data)
    return path
