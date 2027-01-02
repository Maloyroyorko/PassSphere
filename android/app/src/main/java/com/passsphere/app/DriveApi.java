package com.passsphere.app;

import android.net.Uri;
import android.util.Base64;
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
    private static final String UPLOAD="https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id%2Cname%2Cparents%2Csize";
    private static final int MAX=2000000;
    private static boolean exactInt(JSONObject o,String field,int value){
        Object v=o.opt(field);return v instanceof Number&&Double.isFinite(((Number)v).doubleValue())&&((Number)v).doubleValue()==value;
    }
    private static boolean base64(JSONObject o,String field,int length,int min){
        Object value=o.opt(field);if(!(value instanceof String))return false;
        String text=(String)value;
        if(text.length()>MAX||!text.matches("[A-Za-z0-9+/]*={0,2}"))return false;
        byte[] bytes=Base64.decode(text,Base64.NO_WRAP);
        return (length<0||bytes.length==length)&&bytes.length>=min&&text.equals(Base64.encodeToString(bytes,Base64.NO_WRAP));
    }
    static String canonical(String raw){
        if(raw==null||raw.length()>MAX)return null;
        try{
            JSONObject o=new JSONObject(raw);
            boolean legacy=o.length()==8&&exactInt(o,"version",1)&&"PBKDF2-SHA256".equals(o.opt("kdf"))&&exactInt(o,"iterations",600000);
            boolean current=o.length()==10&&exactInt(o,"version",2)&&"scrypt".equals(o.opt("kdf"))&&exactInt(o,"N",65536)&&exactInt(o,"r",8)&&exactInt(o,"p",2);
            if(!(legacy||current)||!"PassSphere".equals(o.opt("format"))||!"AES-256-GCM".equals(o.opt("cipher"))||
                !base64(o,"salt",16,16)||!base64(o,"iv",12,12)||!base64(o,"data",-1,16))return null;
            JSONObject clean=new JSONObject().put("format","PassSphere").put("version",legacy?1:2).put("kdf",legacy?"PBKDF2-SHA256":"scrypt");
            if(legacy)clean.put("iterations",600000);else clean.put("N",65536).put("r",8).put("p",2);
            for(String field:new String[]{"cipher","salt","iv","data"})clean.put(field,o.get(field));
            return clean.toString();
        }catch(Exception e){return null;}
    }
    static boolean encrypted(String raw){return canonical(raw)!=null;}
    static boolean validId(String id){return id!=null&&id.matches("[A-Za-z0-9_-]{1,256}");}
    static final class DriveRequestException extends Exception {
        DriveRequestException(int status){super("Drive request failed (HTTP "+status+"). "+
            (status==400?"Google rejected the request.":status==401?"Reconnect Google Drive.":status==403?"Check Drive API enablement, OAuth permissions and quota.":status==429?"Drive rate limit reached; try again later.":"Try again later."));}
    }
    private static String request(String url,String token,String type,byte[] body,int limit)throws Exception{
        HttpsURLConnection conn=(HttpsURLConnection)new URL(url).openConnection();
        conn.setInstanceFollowRedirects(false);conn.setConnectTimeout(15000);conn.setReadTimeout(30000);
        conn.setRequestProperty("Authorization","Bearer "+token);
        try{
            if(body!=null){
                conn.setRequestMethod("POST");conn.setDoOutput(true);conn.setRequestProperty("Content-Type",type);conn.setFixedLengthStreamingMode(body.length);
                try(OutputStream out=conn.getOutputStream()){out.write(body);}
            }
            int status=conn.getResponseCode();if(status<200||status>=300)throw new DriveRequestException(status);
            try(InputStream in=conn.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                byte[] chunk=new byte[8192];int count,total=0;
                while((count=in.read(chunk))!=-1){total+=count;if(total>limit)throw new IllegalStateException("Response too large");out.write(chunk,0,count);}
                return new String(out.toByteArray(),StandardCharsets.UTF_8);
            }
        }finally{conn.disconnect();}
    }
    private static String backupFolder(String token)throws Exception{
        String endpoint=Uri.parse(FILES).buildUpon()
            .appendQueryParameter("q","trashed = false and 'root' in parents and mimeType = 'application/vnd.google-apps.folder' and appProperties has { key='passsphere' and value='backups-v1' }")
            .appendQueryParameter("fields","files(id)").appendQueryParameter("pageSize","100")
            .appendQueryParameter("orderBy","createdTime").build().toString();
        JSONArray folders=new JSONObject(request(endpoint,token,null,null,65536)).getJSONArray("files");
        if(folders.length()>0){
            String id=folders.getJSONObject(0).getString("id");
            if(!validId(id))throw new IllegalStateException("Invalid folder ID");return id;
        }
        JSONObject metadata=new JSONObject().put("name","PassSphere Backups")
            .put("mimeType","application/vnd.google-apps.folder").put("appProperties",new JSONObject().put("passsphere","backups-v1"));
        String id=new JSONObject(request(FILES+"?fields=id",token,"application/json",metadata.toString().getBytes(StandardCharsets.UTF_8),65536)).getString("id");
        if(!validId(id))throw new IllegalStateException("Invalid folder ID");return id;
    }
    static JSONObject upload(String token,String raw)throws Exception{
        String canonical=canonical(raw);if(canonical==null)throw new IllegalArgumentException("Invalid snapshot");
        String folder=backupFolder(token);
        String boundary="passsphere_"+UUID.randomUUID().toString().replace("-","");
        String name="PassSphere-"+System.currentTimeMillis()+"-"+UUID.randomUUID()+".passsphere";
        JSONObject metadata=new JSONObject().put("name",name).put("mimeType","application/json").put("parents",new JSONArray().put(folder)).put("appProperties",new JSONObject().put("passsphere","vault-v1"));
        String body="--"+boundary+"\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n"+metadata+"\r\n--"+boundary+"\r\nContent-Type: application/json\r\n\r\n"+canonical+"\r\n--"+boundary+"--\r\n";
        JSONObject result=new JSONObject(request(UPLOAD,token,"multipart/related; boundary="+boundary,body.getBytes(StandardCharsets.UTF_8),65536));
        JSONArray parents=result.optJSONArray("parents");boolean matched=false;if(parents!=null)for(int i=0;i<parents.length();i++){if(folder.equals(parents.optString(i)))matched=true;}
        if(!validId(result.optString("id"))||!name.equals(result.optString("name"))||!matched||!String.valueOf(canonical.getBytes(StandardCharsets.UTF_8).length).equals(result.optString("size")))throw new IllegalStateException("Upload metadata unconfirmed");
        return new JSONObject().put("id",result.getString("id")).put("name",result.getString("name"));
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
        String clean=canonical(raw);if(clean==null)throw new IllegalArgumentException("Invalid backup");
        return clean;
    }
}
