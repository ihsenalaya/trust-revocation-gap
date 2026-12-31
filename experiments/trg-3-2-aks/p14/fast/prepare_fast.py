"""Only applied inside the throwaway operator stage after prepare32."""
from pathlib import Path
import shutil

def change(name,edits):
    text=name.read_text()
    for before,after in edits:
        if text.count(before)!=1:
            raise ValueError(f"{name} drift at {before[:40]!r}")
        text=text.replace(before,after)
    name.write_text(text)


def stage():
    root=Path("internal/controller")
    if not Path(".private-stage").is_file() or not (root/"seed32.go").is_file():
        raise ValueError("unscoped stage")
    for name in ("drain.go","drain_test.go"):
        if (root/name).exists():
            raise ValueError("existing file")
        shutil.copyfile(Path(__file__).with_name(name),root/name)
    change(root/"trg31_effects.go",[
      ('"errors"','"errors"\n "os"'),
      ('if len(left) > 0 {','''if len(left)>0 && len(errs)==0 && c.backend=="B" && !c.cilium {
        if p:=pending32(f,&observed,pods,left,os.Getenv(fastKey));p!=nil{return p}
    }
    if len(left) > 0 {''')])
    change(root/"trg31.go",[
      ('type control31 struct {','type control31 struct {\n drain *draining32'),
      ('op := "applied"\n\tif actionErr != nil {\n\t\top = "failed"\n\t}', 'op := failedOrPending(actionErr)'),
      ('statusErr := c.status(ctx, &f, op)','statusErr := c.status(ctx, &f, op)\n c.stateFast(&f,op,actionErr,statusErr)'),
      ('''select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}''','''if !c.fastWait(ctx,delay){return nil}''')])

if __name__=="__main__":
    stage()
