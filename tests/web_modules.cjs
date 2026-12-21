// Link actual ES modules in an isolated browser-like context. Node requires
// --experimental-vm-modules for vm.SourceTextModule.
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");

async function loadModules(context, entry="app.js") {
  const modules = new Map();
  const load = id => {
    if (!modules.has(id)) {
      const code=fs.readFileSync(path.join("web",id),"utf8");
      modules.set(id,new vm.SourceTextModule(code,{context,identifier:id}));
    }
    return modules.get(id);
  };
  const root=load(entry);
  await root.link((specifier,from)=>load(path.join(path.dirname(from.identifier),specifier)));
  await root.evaluate();
  return name=>modules.get(name).namespace;
}

async function consoleApp(dom,lang){
  const ctx=dom.getInternalVMContext();
  dom.window.localStorage.setItem("dagger_lang",lang);
  dom.window.matchMedia=()=>({matches:true});
  for(const tag of dom.window.document.querySelectorAll("script[src]")){
    const name=path.basename(new URL(tag.src).pathname);
    if(tag.type==="module") return loadModules(ctx,name);
    vm.runInContext(fs.readFileSync(path.join("web",name),"utf8"),ctx,{filename:name});
  }
  throw new Error("Missing module entry");
}
module.exports={loadModules,consoleApp};
