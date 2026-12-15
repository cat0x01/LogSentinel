from pathlib import Path
class FileCollector:
    """Rotation- and truncation-aware polling tail."""
    def __init__(self,path,process_existing=False):
        self.path=Path(path);self.position=0;self.inode=None;self.initialized=False;self.process_existing=process_existing
    def poll(self):
        if not self.path.exists():return []
        stat=self.path.stat()
        if not self.initialized:
            self.position=0 if self.process_existing else stat.st_size;self.initialized=True;self.inode=stat.st_ino
        elif stat.st_ino!=self.inode or stat.st_size<self.position:self.position=0;self.inode=stat.st_ino
        with self.path.open(errors="replace") as f:
            f.seek(self.position); lines=f.readlines();self.position=f.tell()
        return [x.rstrip("\\r\\n") for x in lines]
