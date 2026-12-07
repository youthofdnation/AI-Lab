// Self-extracting Railway Function payload for the Owner Gateway (the Function file limit is 98,295 bytes).
// Input: the bundle after `bun build --minify` and compact-utf8.mjs. Output, written over the input: a small loader
// holding that exact bundle deflated. At start the loader inflates it, checks its SHA-256, writes it into a new
// private temp folder and imports it, so the gateway runs unchanged (Bun.serve starts inside it as before) and every
// named export is re-exported. Lossless: the inflated bytes are proven equal to the input before anything is written.
import {readFileSync,writeFileSync,mkdtempSync,copyFileSync,rmSync} from "node:fs";
import {deflateRawSync,inflateRawSync} from "node:zlib";
import {createHash} from "node:crypto";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {pathToFileURL} from "node:url";

const file=process.argv[2];
if(!file)throw Error("usage: node compact-pack.mjs <bundle.js>");
const code=readFileSync(file);
if(code.toString("utf8").startsWith("// RIAN Owner Gateway (self-extracting)"))throw Error("Bundle is already packed");

// Export names: import a copy with the Bun API stubbed and test mode on, so no server starts.
const dir=mkdtempSync(join(tmpdir(),"rian-pack-")),copy=join(dir,"bundle.mjs");
let names;
try{
  copyFileSync(file,copy);
  globalThis.Bun={env:{RIAN_TEST_MODE:"1"},serve(){throw Error("RIAN_PACK_MUST_NOT_SERVE")}};
  names=Object.keys(await import(pathToFileURL(copy).href)).sort();
}finally{rmSync(dir,{recursive:true,force:true});}
if(!names.length||names.some(n=>!/^[A-Za-z_$][\w$]{1,80}$/.test(n)))throw Error("Unexpected export names: "+names.join(","));

const packed=deflateRawSync(code,{level:9});
if(!inflateRawSync(packed).equals(code))throw Error("Deflate roundtrip changed bytes; refusing to write");
const sha=createHash("sha256").update(code).digest("hex");
const loader="// RIAN Owner Gateway (self-extracting). Inflated bundle SHA-256 "+sha+"\n"+
  "// Built from gateway.ts: compact-css.mjs, bun build --minify, compact-utf8.mjs, compact-pack.mjs.\n"+
  'import{inflateRawSync as Z}from"node:zlib";import{mkdtempSync as M,writeFileSync as W}from"node:fs";import{tmpdir as T}from"node:os";import{join as J}from"node:path";import{createHash as H}from"node:crypto";import{pathToFileURL as U}from"node:url";\n'+
  'const C=Z(Buffer.from("'+packed.toString("base64")+'","base64"));\n'+
  'if(H("sha256").update(C).digest("hex")!=="'+sha+'")throw Error("RIAN_GATEWAY_PACK_CORRUPT");\n'+
  'const F=J(M(J(T(),"rian-gw-")),"gateway.mjs");W(F,C,{mode:0o600});\n'+
  "const G=await import(U(F).href);\n"+
  "export const{"+names.join(",")+"}=G;\n";
writeFileSync(file,loader);
console.log(JSON.stringify({event:"RIAN_GATEWAY_PACK",file,exports:names.length,before_bytes:code.length,after_bytes:Buffer.byteLength(loader),sha256:sha}));
