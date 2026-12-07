use std::{fs, path::Path, process::Command};
use tts::compiler::{TSC_FLAGS, typecheck_files};

#[test]
fn expression_typing_agrees_with_pinned_typescript() {
    let valid = [
        "function f(xs:[number,number]):[number,number,string]{return [...xs,'x'];}",
        "function f(xs:[string,number]|[string,string]):[string,number|string]{return [...xs];}",
        "function f(xs:({k:'a'}|{k:'b'})[]):{k:'a'}[]{return xs.filter(x=>x.k==='a');}",
        "function f(xs:number[]):number[]{return [1,...xs,2];}",
        "function f(xs:number[]):number{return xs.reduceRight((a,x)=>1,0);}",
        "function f(xs:number[]):string{return xs.reduce<string>((a,x)=>a+x,'');}",
        "function f(xs:(number|string)[]):number[]{return xs.filter(x=>typeof x==='number');}",
        "function f(xs:(number|null)[]):number[]{return xs.filter(x=>{return x!==null;});}",
        "function f(xs:(number|null|undefined)[]):number[]{return xs.filter(x=>x!=null);}",
        "function f(xs:(number|string)[]):string|undefined{return xs.find(x=>typeof x==='string');}",
        "function f(){return Object.fromEntries<number>([['key',1]]);}",
        "function f(xs:unknown[][]){return Object.fromEntries(xs);}",
        "function f(xs:Map<string,number>){return Object.fromEntries(xs.entries());}",
        "function f(value:unknown){return Object.fromEntries([['state',value]]).state;}",
    ];
    let invalid = [
        "function f(xs:number[]):[number]{return [...xs];}",
        "function f(xs:number[]):[number,number]{return [1,...xs];}",
        "function f(xs:number[]):1{return xs.reduce((a,x)=>1,0);}",
        "function f(xs:number[]):1{return xs.reduceRight((a,x)=>1);}",
        "function f(xs:(number|null)[]):number[]{return xs.filter(x=>!!x);}",
        "function f(xs:(number|string)[]):number[]{return xs.filter((x):boolean=>typeof x==='number');}",
        "function f(xs:number[]){return Object.fromEntries(xs);}",
        "function f(xs:unknown[][]){return Object.fromEntries<number>(xs);}",
        "function f(){return Object.fromEntries<number>([['key','wrong']]);}",
        "function f(xs:{a:number}){return Object.fromEntries(xs);}",
    ];
    let dir = std::env::temp_dir().join(format!("tts-expr-regressions-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    for (index, (source, want)) in valid
        .into_iter()
        .map(|s| (s, true))
        .chain(invalid.into_iter().map(|s| (s, false)))
        .enumerate()
    {
        let file = dir.join(format!("case{index}.ts"));
        fs::write(&file, source).unwrap();
        let reference =
            Command::new(Path::new(env!("CARGO_MANIFEST_DIR")).join("node_modules/.bin/tsc"))
                .args(TSC_FLAGS)
                .arg(&file)
                .output()
                .unwrap();
        assert_eq!(
            reference.status.success(),
            want,
            "tsc: {source}: {}",
            String::from_utf8_lossy(&reference.stdout)
        );
        assert_eq!(typecheck_files(&[&file]), want, "native: {source}");
    }
    fs::remove_dir_all(dir).unwrap();
}
