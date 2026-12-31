# Appended only to the private Fast02 build stage. Keep the final native fence.
def converge_stage():
    root=Path("internal/controller")
    for name in ("converge.go","converge_test.go"):
        if (root/name).exists():
            raise ValueError("foreign precheck")
        shutil.copyfile(Path(__file__).with_name(name),root/name)
    check='current, err := c.afterScale31(ctx, f, &observed)'
    change(root/"trg31_effects.go", [(check,'if err:=c.converge32(ctx,f,&observed);err!=nil{return err}\n'+check)])

if __name__=="__main__":
    converge_stage()
