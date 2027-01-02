import {writeFile,readFile} from 'node:fs/promises';
import {createRequire} from 'node:module';
const {credentials}=createRequire(import.meta.url)('../desktop/drive.cjs');
try{
  const raw=process.env.PASSSPHERE_DESKTOP_OAUTH_JSON|| (process.argv[2]?await readFile(process.argv[2],'utf8'):'');
  const installed=credentials(raw);
  await writeFile(new URL('../desktop/oauth-client.json',import.meta.url),JSON.stringify({installed}),{mode:0o600});
  console.log('PassSphere desktop OAuth client configured.');
}catch{console.error('Missing or invalid registered Desktop OAuth client JSON.');process.exitCode=1;}
