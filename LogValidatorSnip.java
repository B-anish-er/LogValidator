package com.tracevalidator;                                                                                                          
                                                                                                                                       
  import javax.net.ssl.*;                                                                                                              
  import java.io.*;                                                                                                                    
  import java.net.*;                                                                                                                   
  import java.security.cert.X509Certificate;                                                                                           
  import java.util.*;                                                                                                                  
  import java.nio.charset.StandardCharsets;                                                                                            
                                                                                                                                       
  public class LogApiClient {                                                                                                          
                                                                                                                                       
      private final ConfigManager config;                                                                                              
                                                            
      public LogApiClient(ConfigManager config) {                                                                                      
          this.config = config;                             
          disableSslVerification();                                                                                                    
      }                                                                                                                                
                                                                                                                                       
      public List<String> fetchLogs(String traceId) throws Exception {                                                                 
          String apiUrl = config.get("log.api.url");        
          if (apiUrl == null || apiUrl.isEmpty()) {                                                                                    
              throw new Exception("log.api.url is not configured.");                                                                   
          }                                                                                                                            
                                                                                                                                       
          String username = config.get("log.api.username");                                                                            
          String password = config.get("log.api.password"); 
          String traceIdField = config.get("log.api.body.traceid.field", "X-BOA-Trace-ID");                                            
          String responseField = config.get("log.api.response.field", "information");                                                  
                                                                                                                                       
          String credentials = username + ":" + password;                                                                              
          String basicAuth = "Basic " + Base64.getEncoder().encodeToString(                                                            
                  credentials.getBytes(StandardCharsets.UTF_8));                                                                       
                                                                                                                                       
          String jsonBody = "{\"" + escapeJson(traceIdField) + "\":\"" + escapeJson(traceId) + "\"}";                                  
                                                                                                                                       
          URL url = new URL(apiUrl);                                                                                                   
          HttpURLConnection conn = (HttpURLConnection) url.openConnection();
          conn.setRequestMethod("POST");                                                                                               
          conn.setConnectTimeout(30000);                                                                                               
          conn.setReadTimeout(60000);                                                                                                  
          conn.setDoOutput(true);                                                                                                      
                                                                                                                                       
          conn.setRequestProperty("Content-Type", "application/json");                                                                 
          conn.setRequestProperty("Accept-Encoding", "gzip, deflate");                                                                 
          conn.setRequestProperty("Authorization", basicAuth);                                                                         
                                                                                                                                       
          Map<String, String> extraHeaders = config.getByPrefix("log.api.header.");                                                    
          for (Map.Entry<String, String> entry : extraHeaders.entrySet()) {                                                            
              conn.setRequestProperty(entry.getKey(), entry.getValue());                                                               
          }                                                                                                                            
                                                                                                                                       
          byte[] bodyBytes = jsonBody.getBytes(StandardCharsets.UTF_8);                                                                
          conn.setRequestProperty("Content-Length", String.valueOf(bodyBytes.length));
          try (OutputStream os = conn.getOutputStream()) {                                                                             
              os.write(bodyBytes);
          }                                                                                                                            
                                                            
          int status = conn.getResponseCode();
          InputStream responseStream = (status >= 200 && status < 300)
                  ? conn.getInputStream()
                  : conn.getErrorStream();

          String responseBody = readStream(responseStream, conn.getContentEncoding());

          if (status < 200 || status >= 300) {
              throw new Exception("Log API returned HTTP " + status + ": " + responseBody);
          }

          return parseLogLines(responseBody, responseField, traceId);
      }

      private List<String> parseLogLines(String responseBody, String responseField, String traceId) {
          List<String> result = new ArrayList<>();
          try {
              String[] pathParts = responseField.split("\\.");
              String current = responseBody.trim();

              for (String key : pathParts) {
                  current = extractJsonValue(current, key);
                  if (current == null || current.isEmpty()) break;
              }

              if (current == null || current.isEmpty()) {
                  for (String line : responseBody.split("\\r?\\n")) {
                      if (line.contains(traceId)) result.add(line.trim());
                  }
                  return result;
              }

              current = current.trim();

              if (current.startsWith("[")) {
                  result = extractJsonArrayStrings(current);
              } else if (current.startsWith("\"")) {
                  String unquoted = unquoteJsonString(current);
                  for (String line : unquoted.split("\\r?\\n")) {
                      if (!line.trim().isEmpty()) result.add(line.trim());
                  }
              } else {
                  result.add(current);
              }

              List<String> filtered = new ArrayList<>();
              for (String line : result) {
                  if (line.contains(traceId)) filtered.add(line);
              }
              return filtered.isEmpty() ? result : filtered;

          } catch (Exception e) {
              List<String> raw = new ArrayList<>();
              raw.add("WARNING: Could not parse JSON response. Raw output:");
              raw.add(responseBody);
              return raw;
          }
      }

      private String extractJsonValue(String json, String key) {
          String search = "\"" + key + "\"";
          int keyIdx = json.indexOf(search);
          if (keyIdx < 0) return null;

          int colonIdx = json.indexOf(":", keyIdx + search.length());
          if (colonIdx < 0) return null;

          int valueStart = colonIdx + 1;
          while (valueStart < json.length() && Character.isWhitespace(json.charAt(valueStart))) {
              valueStart++;
          }
          if (valueStart >= json.length()) return null;

          char first = json.charAt(valueStart);                                                                                        
   
          if (first == '"') {                                                                                                          
              int end = findEndOfJsonString(json, valueStart + 1);
              return json.substring(valueStart, end + 1);                                                                              
          } else if (first == '[') {                                                                                                   
              int end = findMatchingBracket(json, valueStart, '[', ']');                                                               
              return json.substring(valueStart, end + 1);                                                                              
          } else if (first == '{') {                                                                                                   
              int end = findMatchingBracket(json, valueStart, '{', '}');                                                               
              return json.substring(valueStart, end + 1);                                                                              
          } else {                                                                                                                     
              int end = valueStart;                                                                                                    
              while (end < json.length() && ",}]".indexOf(json.charAt(end)) < 0) end++;                                                
              return json.substring(valueStart, end).trim();                                                                           
          }                                                                                                                            
      }                                                                                                                                
                                                                                                                                       
      private List<String> extractJsonArrayStrings(String array) {                                                                     
          List<String> items = new ArrayList<>();                                                                                      
          int i = 1;                                                                                                                   
          while (i < array.length()) {                                                                                                 
              char c = array.charAt(i);                                                                                                
              if (c == '"') {                                                                                                          
                  int end = findEndOfJsonString(array, i + 1);                                                                         
                  items.add(unquoteJsonString(array.substring(i, end + 1)));                                                           
                  i = end + 1;                                                                                                         
              } else if (c == '{') {                                                                                                   
                  int end = findMatchingBracket(array, i, '{', '}');                                                                   
                  items.add(array.substring(i, end + 1));                                                                              
                  i = end + 1;                                                                                                         
              } else {                                                                                                                 
                  i++;                                                                                                                 
              }                                                                                                                        
          }                                                                                                                            
          return items;                                     
      }                                                                                                                                
                                                            
      private int findEndOfJsonString(String s, int fromIndex) {                                                                       
          int i = fromIndex;                                
          while (i < s.length()) {                                                                                                     
              char c = s.charAt(i);                                                                                                    
              if (c == '\\') { i += 2; continue; }                                                                                     
              if (c == '"') return i;                                                                                                  
              i++;                                                                                                                     
          }                                                 
          return s.length() - 1;                                                                                                       
      }                                                                                                                                
                                                                                                                                       
      private int findMatchingBracket(String s, int start, char open, char close) {                                                    
          int depth = 0;                                                                                                               
          boolean inString = false;                                                                                                    
          for (int i = start; i < s.length(); i++) {                                                                                   
              char c = s.charAt(i);                                                                                                    
              if (c == '"' && (i == 0 || s.charAt(i - 1) != '\\')) inString = !inString;                                               
              if (inString) continue;                                                                                                  
              if (c == open) depth++;                                                                                                  
              else if (c == close) { depth--; if (depth == 0) return i; }                                                              
          }                                                                                                                            
          return s.length() - 1;                                                                                                       
      }                                                                                                                                
                                                            
      private String unquoteJsonString(String s) {                                                                                     
          if (s.startsWith("\"") && s.endsWith("\"")) s = s.substring(1, s.length() - 1);
          return s.replace("\\\"", "\"").replace("\\n", "\n").replace("\\r", "\r")                                                     
                  .replace("\\t", "\t").replace("\\\\", "\\");                                                                         
      }                                                                                                                                
                                                                                                                                       
      private String escapeJson(String s) {                                                                                            
          return s.replace("\\", "\\\\").replace("\"", "\\\"")
                  .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t");                                                     
      }                                                                                                                                
                                                                                                                                       
      private String readStream(InputStream is, String encoding) throws IOException {                                                  
          if (is == null) return "";                        
          InputStream wrapped = is;                                                                                                    
          if ("gzip".equalsIgnoreCase(encoding)) {                                                                                     
              wrapped = new java.util.zip.GZIPInputStream(is);                                                                         
          }                                                                                                                            
          BufferedReader reader = new BufferedReader(                                                                                  
                  new InputStreamReader(wrapped, StandardCharsets.UTF_8));                                                             
          StringBuilder sb = new StringBuilder();                                                                                      
          String line;                                                                                                                 
          while ((line = reader.readLine()) != null) {                                                                                 
              sb.append(line).append("\n");                                                                                            
          }                                                                                                                            
          return sb.toString();                                                                                                        
      }                                                                                                                                
                                                                                                                                       
      private void disableSslVerification() {                                                                                          
          try {                                                                                                                        
              TrustManager[] trustAll = new TrustManager[]{                                                                            
                  new X509TrustManager() {                                                                                             
                      public X509Certificate[] getAcceptedIssuers() { return null; }                                                   
                      public void checkClientTrusted(X509Certificate[] c, String a) {}                                                 
                      public void checkServerTrusted(X509Certificate[] c, String a) {}                                                 
                  }                                                                                                                    
              };                                                                                                                       
              SSLContext sc = SSLContext.getInstance("TLS");                                                                           
              sc.init(null, trustAll, new java.security.SecureRandom());                                                               
              HttpsURLConnection.setDefaultSSLSocketFactory(sc.getSocketFactory());                                                    
              HttpsURLConnection.setDefaultHostnameVerifier((hostname, session) -> true);                                              
          } catch (Exception e) {                                                                                                      
              System.err.println("Warning: could not disable SSL verification: " + e.getMessage());                                    
          }                                                                                                                            
      }                                                                                                                                
  }