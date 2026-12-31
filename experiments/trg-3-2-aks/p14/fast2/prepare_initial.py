# Appended only to the pinned fast stage; no historical source is modified.
def initial_stage():
    root=Path("internal/controller")
    for name in ("baseline.go","baseline_test.go"):
        if (root/name).exists():
            raise ValueError("foreign baseline")
        shutil.copyfile(Path(__file__).with_name(name),root/name)
    change(root/"trg31_effects.go",[
      ('"errors"\n "os"','"errors"'),
      ('npErr := c.network(ctx, f, allow)', '''if allow && rememberEnabled(){f.candidate=baseline32(f,pods)}
    npErr := c.network(ctx, f, allow)'''),
      ('left,os.Getenv(fastKey)', 'left,c.originFor(f)')])
    change(root/"trg31.go",[
      ('type control31 struct {','type control31 struct {\n origin *originProof'),
      ('type frame31 struct {','type frame31 struct {\n candidate *originProof'),
      ('''if err := c.Get(ctx, c.key(c.name), &f.ata); err != nil {
		return err
	}
	if err := c.Get(ctx, c.key(c.work), &f.dep); err != nil {''',
       'if err := c.readPair(ctx, f); err != nil {'),
      ('c.stateFast(&f,op,actionErr,statusErr)',
       '''c.certify(&f,op,actionErr,statusErr)
       c.stateFast(&f,op,actionErr,statusErr)''')])
    change(root/"drain.go",[
      ('if os.Getenv(fastKey) == "" {','if os.Getenv(fastKey) == "" && !(rememberEnabled() && f.desired.State=="REVOKED") {')])

if __name__=="__main__":
    initial_stage()
