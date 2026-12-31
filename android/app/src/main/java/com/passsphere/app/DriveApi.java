package com.passsphere.app;

import android.net.Uri;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import javax.net.ssl.HttpsURLConnection;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

final class DriveApi {
    static final String SCOPE="https://www.googleapis.com/auth/drive.file";
    private static final String FILES="https://www.googleapis.com/drive/v3/files";
    private static final String UPLOAD="https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id";
    private static final int MAX=2000000;
    static boolean encrypted(String raw){
        if(raw==null||raw.length()>MAX)return false;
        try{
            JSONObject o=new JSONObject(raw);
            boolean legacy=o.length()==8&&o.getInt("version")==1&&"PBKDF2-SHA256".equals(o.getString("kdf"))&&o.getInt("iterations")==600000;
            boolean current=o.length()==10&&o.getInt("version")==2&&"scrypt".equals(o.getString("kdf"))&&o.getInt("N")==65536&&o.getInt("r")==8&&o.getInt("p")==2;
            return (legacy||current)&&"PassSphere".equals(o.getString("format"))&&"AES-256-GCM".equals(o.getString("cipher"))&&
                o.getString("salt").matches("[A-Za-z0-9+/]{22}==")&&o.getString("iv").matches("[A-Za-z0-9+/]{16}")&&
                o.getString("data").length()>=24&&o.getString("data").matches("[A-Za-z0-9+/]*={0,2}");
        }catch(Exception e){return false;}
    }
    static boolean validId(String id){return id!=null&&id.matches("[A-Za-z0-9_-]{1,256}");}
    private static String request(String url,String token,String type,byte[] body,int limit)throws Exception{
        HttpsURLConnection conn=(HttpsURLConnection)new URL(url).openConnection();
        conn.setInstanceFollowRedirects(false);conn.setConnectTimeout(15000);conn.setReadTimeout(30000);
        conn.setRequestProperty("Authorization","Bearer "+token);
        try{
            if(body!=null){
                conn.setRequestMethod("POST");conn.setDoOutput(true);conn.setRequestProperty("Content-Type",type);conn.setFixedLengthStreamingMode(body.length);
                try(OutputStream out=conn.getOutputStream()){out.write(body);}
            }
            int status=conn.getResponseCode();if(status<200||status>=300)throw new IllegalStateException("Request failed");
            try(InputStream in=conn.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                byte[] chunk=new byte[8192];int count,total=0;
                while((count=in.read(chunk))!=-1){total+=count;if(total>limit)throw new IllegalStateException("Response too large");out.write(chunk,0,count);}
                return new String(out.toByteArray(),StandardCharsets.UTF_8);
            }
        }finally{conn.disconnect();}
    }
    static void upload(String token,String raw)throws Exception{
        if(!encrypted(raw))throw new IllegalArgumentException("Invalid snapshot");
        String boundary="passsphere_"+UUID.randomUUID().toString().replace("-","");
        String name="PassSphere-"+System.currentTimeMillis()+"-"+UUID.randomUUID()+".passsphere";
        JSONObject metadata=new JSONObject().put("name",name).put("mimeType","application/json").put("appProperties",new JSONObject().put("passsphere","vault-v1"));
        JSONObject input=new JSONObject(raw);JSONObject canonical=new JSONObject();
        for(String field:input.getInt("version")==1?new String[]{"format","version","kdf","iterations","cipher","salt","iv","data"}:new String[]{"format","version","kdf","N","r","p","cipher","salt","iv","data"})canonical.put(field,input.get(field));
        String body="--"+boundary+"\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n"+metadata+"\r\n--"+boundary+"\r\nContent-Type: application/json\r\n\r\n"+canonical.toString()+"\r\n--"+boundary+"--\r\n";
        JSONObject result=new JSONObject(request(UPLOAD,token,"multipart/related; boundary="+boundary,body.getBytes(StandardCharsets.UTF_8),65536));
        if(!validId(result.optString("id")))throw new IllegalStateException("Upload unconfirmed");
    }
    static JSONArray list(String token)throws Exception{
        String endpoint=Uri.parse(FILES).buildUpon()
            .appendQueryParameter("q","trashed = false and name contains 'PassSphere-' and name contains '.passsphere'")
            .appendQueryParameter("fields","files(id,name,modifiedTime,size),nextPageToken")
            .appendQueryParameter("pageSize","100").appendQueryParameter("orderBy","modifiedTime desc").build().toString();
        JSONArray files=new JSONObject(request(endpoint,token,null,null,250000)).optJSONArray("files");
        JSONArray result=new JSONArray();
        if(files!=null)for(int i=0;i<files.length();i++){
            JSONObject file=files.optJSONObject(i);if(file==null)continue;
            String id=file.optString("id"),name=file.optString("name");
            long size=file.optLong("size",-1);
            if(!validId(id)||!name.startsWith("PassSphere-")||!name.endsWith(".passsphere")||size<0||size>MAX)continue;
            result.put(new JSONObject().put("id",id).put("name",name.substring(0,Math.min(name.length(),180))).put("modified",file.optString("modifiedTime")));
        }
        return result;
    }
    static String download(String token,String id)throws Exception{
        if(!validId(id))throw new IllegalArgumentException("Invalid file ID");
        String raw=request(FILES+"/"+id+"?alt=media",token,null,null,MAX);
        if(!encrypted(raw))throw new IllegalArgumentException("Invalid backup");
        return raw;
    }
}
