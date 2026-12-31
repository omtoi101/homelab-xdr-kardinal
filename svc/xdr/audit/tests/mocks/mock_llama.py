import http.server, json
import sys
KEY = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] != '-' else None     # like llama-server --api-key
BIND = sys.argv[3] if len(sys.argv) > 3 else '127.0.0.1'
PUBLIC = {'/health', '/v1/health', '/models', '/v1/models', '/api/tags'}     # llama.cpp server: public even with a key
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        if KEY and self.path not in PUBLIC and self.headers.get('Authorization') != 'Bearer ' + KEY:
            self.send_response(401); self.end_headers(); self.wfile.write(b'{"error":{"code":401,"message":"Invalid API Key"}}'); return
        r={'/health':{'status':'ok'},'/props':{'default_generation_settings':{'n_ctx':40960},'total_slots':1,'model_path':'/models/Qwen3-4B-Q4.gguf','build_info':'b9999','chat_template':'x'},
           '/slots':[{'id':0,'n_ctx':40960,'is_processing':False}],'/v1/models':{'data':[{'id':'qwen3-4b'}]}}
        if self.path=='/metrics':
            b=b'llamacpp:prompt_tokens_total 1000\nllamacpp:tokens_predicted_total 500\nllamacpp:tokens_predicted_seconds_total 25\nllamacpp:prompt_seconds_total 2\nllamacpp:kv_cache_usage_ratio 0.4\nllamacpp:requests_processing 0\nllamacpp:requests_deferred 0\n'
            self.send_response(200); self.end_headers(); self.wfile.write(b); return
        if self.path in r: self.send_response(200); self.end_headers(); self.wfile.write(json.dumps(r[self.path]).encode())
        else: self.send_response(404); self.end_headers()
http.server.HTTPServer((BIND,int(sys.argv[1])),H).serve_forever()
