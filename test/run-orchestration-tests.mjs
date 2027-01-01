import {build} from 'esbuild'
import {mkdtemp,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {spawnSync} from 'node:child_process'
const dir=await mkdtemp(join(tmpdir(),'psm-unit-'))
try {
 const outfile=join(dir,'test.cjs')
 await build({entryPoints:['test/orchestration.test.mjs'],bundle:true,format:'cjs',platform:'node',outfile})
 const run=spawnSync(process.execPath,['--test',outfile],{stdio:'inherit'})
 process.exitCode=run.status??1
}finally{await rm(dir,{recursive:true,force:true})}
