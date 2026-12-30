package main
import (
 "os"
 "sigs.k8s.io/yaml"
)
func main(){
 b,err:=os.ReadFile("operator/config/crd/bases/trust.trustgap.io_artifacttrustassessments.yaml")
 if err!=nil{panic(err)}
 d,err:=yaml.YAMLToJSONStrict(b)
 if err!=nil{panic(err)}
 if err=os.WriteFile("ata.json",d,0644);err!=nil{panic(err)}
}
