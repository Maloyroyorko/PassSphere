const fs=require('node:fs');
const path=require('node:path');
const {credentials}=require('./drive.cjs');
function loadClient(file=path.join(__dirname,'oauth-client.json')){
  try{const stat=fs.statSync(file);if(!stat.isFile()||stat.size>65536)return null;
    return credentials(fs.readFileSync(file,'utf8'));
  }catch{return null;}
}
module.exports={loadClient};
