import json
import time
import os
import subprocess
from openai import OpenAI
from collections import deque

# --- CẤU HÌNH HỆ THỐNG ---
GROQ_API_KEY = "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" 
LOG_PATH = "/var/ossec/logs/alerts/alerts.json"
WHITELIST_IPS = ["127.0.0.1", "127.0.1.1", "192.168.1.100", "1.1.1.1", "192.168.42.133", "192.168.42.137"] 
MITRE_MAP = {
    "ssh login success": "T1078.004",
    "successful login": "T1078",
    "authentication success": "T1078",
    "invalid user": "T1078",
    "failed password": "T1110.001",
    "authentication failure": "T1110",
    "sudo to root": "T1548.003",
    "successful sudo": "T1548.003",
    "agent stopped": "T1562.001",
    "wazuh agent stopped": "T1562.001",
    "netstat": "T1046",
    "listened ports status": "T1046",
    "new port opened": "T1046",
    "firewall disabled": "T1562.004",
    "log deleted": "T1070.001",
    "/etc/passwd": "T1098",
    "passwd was modified": "T1098",
    "integrity checksum changed": "T1565.001",
    "file modified": "T1565.001",
}
def get_mitre(description: str):
    desc = (description or "").lower()

    for key, mitre in MITRE_MAP.items():
        if key in desc:
            return mitre

    return "T0000"
MODELS = ['llama-3.3-70b-versatile', 'llama-3.1-8b-instant', 'mixtral-8x7b-32768']

client = OpenAI(api_key=GROQ_API_KEY, base_url="https://api.groq.com/openai/v1")

class AIHandler:
    def is_safe_target(self,ip):
    	if not ip:
        	return False
    	if ip in WHITELIST_IPS:
        	return False
    	if ip in ["127.0.0.1", "localhost"]:
        	return False
    	return True
    def get_last_suspicious_ip(self):
    	for event in reversed(self.event_memory):
        	ip = event.get("srcip")
        	if ip and ip != "unknown" and ip not in WHITELIST_IPS:
            		return ip
    	return "unknown"
    def __init__(self):
        self.current_model_index = 0
        self.model_name = MODELS[self.current_model_index]
        self.event_memory = deque(maxlen=20) # Tăng lên 20 để chứa nhiều log nhỏ hơn

    def switch_model(self):
        self.current_model_index = (self.current_model_index + 1) % len(MODELS)
        self.model_name = MODELS[self.current_model_index]
        print(f"\n[!] Chuyển sang model dự phòng: {self.model_name}")

    def add_to_memory(self, alert):
        src_ip = alert.get("data", {}).get("srcip") or alert.get("srcip") or "unknown"
        event_summary = {
            "time": alert.get("timestamp"),
            "level": alert.get("rule", {}).get("level"),
            "description": alert.get("rule", {}).get("description"),
            "srcip": src_ip,
            "log": alert.get("full_log", "")[:300]
        }
        self.event_memory.append(event_summary)

    def analyze(self, current_alert):
        src_ip = current_alert.get("data", {}).get("srcip") or current_alert.get("srcip") or "unknown"
        prompt = f"""
Bạn là hệ thống SOAR chuyên nghiệp.

BỐI CẢNH HỆ THỐNG:
{json.dumps(list(self.event_memory), indent=2)}

SỰ KIỆN HIỆN TẠI:
{current_alert.get('rule', {}).get('description')} 
(Level: {current_alert.get('rule', {}).get('level')})

MITRE_CODE (DO HỆ THỐNG CUNG CẤP):
{get_mitre(current_alert.get('rule', {}).get('description'))}

QUY TẮC:
- KHÔNG được tự tạo MITRE
- KHÔNG được thay đổi MITRE_CODE
- Nếu không tìm thấy IP hợp lệ thì để "unknown"
- Chỉ block khi thực sự nghi ngờ
- Không được tạo thêm text ngoài JSON
- Không giải thích ngoài JSON
- Không xuống dòng ngoài JSON

Trả về JSON:
{{
    "is_attack": true,
    "mitre": "{get_mitre(current_alert.get('rule', {}).get('description'))}",
    "confidence": 0.0,
    "action": "block_ip",
    "target": "IP",
    "reason": "giải thích ngắn"
}}
"""

        for _ in range(len(MODELS)):
            try:
                print(f"    [...] Đang gửi Context ({len(self.event_memory)} logs) tới AI...")
                response = client.chat.completions.create(
                    model=self.model_name,
                    messages=[{"role": "user", "content": prompt}],
                    response_format={"type": "json_object"},
                    timeout=15
                )
                content = response.choices[0].message.content.strip()

# FIX JSON lỗi (cắt phần thừa)
                start = content.find("{")
                end = content.rfind("}")

                if start != -1 and end != -1:
                    content = content[start:end+1]
                else:
                    print("[AI ERROR] JSON không hợp lệ")
                    return json.dumps({"is_attack": False, "action": "none"})

                return content
            except Exception as e:
                self.switch_model()
                time.sleep(1)
        return json.dumps({"is_attack": False, "action": "none", "reason": "AI Error"})

ai_handler = AIHandler()

def execute_soar_action(ai_response, alert_data):
    try:
        try:
            decision = json.loads(ai_response)
        except Exception as e:
            print(f"[AI JSON ERROR]: {e}")
            print(f"[RAW AI]: {ai_response}")
            return
        if decision.get("target") == "unknown":
            decision["target"] = ai_handler.get_last_suspicious_ip()
        action = decision.get("action")
        target = decision.get("target")
        reason = decision.get("reason", "N/A")
        agent_id = alert_data.get("agent", {}).get("id", "000")
        confidence = decision.get("confidence", 0)
        if (
    action == "block_ip"
    and confidence >= 0.7
    and target
    and target not in WHITELIST_IPS
    and target != "unknown"
    and ai_handler.is_safe_target(target)
):
            print(f"    ===> [Alert]: CHẶN IP {target} (Agent {agent_id})")
            print(f"    ===> [LÝ DO]: {reason}")
            cmd = f"sudo /var/ossec/bin/agent_control -b {target} -f firewall-drop0 -u {agent_id}"
            subprocess.run(cmd, shell=True, capture_output=True)
            
            with open("soar_history.log", "a") as f:
                f.write(f"{time.ctime()}: Blocked {target} - {reason}\n")
        else:
            print(f"    [-] AI quyết định: KHÔNG CHẶN (Target: {target})")
                
    except Exception as e:
        print(f"    [Error Exec]: {e}")
def write_ai_alert(alert_data, ai_decision):
    try:
        decision_json = json.loads(ai_decision)

        record = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "agent": alert_data.get("agent", {}),
            "rule": alert_data.get("rule", {}),
            "srcip": decision_json.get("target", "unknown"),
            "action": decision_json.get("action"),
            "confidence": decision_json.get("confidence", 0),
            "mitre": decision_json.get("mitre"),
            "reason": decision_json.get("reason")
        }

        with open("/var/ossec/logs/alert_ai.log", "a") as f:
            f.write(json.dumps(record) + "\n")

    except Exception as e:
        print(f"[Error write_ai_alert]: {e}")
def monitor_log():
    print(f"--- SOC AI: FULL VISIBILITY & CORRELATION MODE ---")
    if not os.path.exists(LOG_PATH): 
        return

    with open(LOG_PATH, "r") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.1)
                continue
            
            try:
                try:
                    alert = json.loads(line)
                except json.JSONDecodeError:
                    #print("[SKIP] JSON lỗi từ Wazuh")
                    continue
                lvl = alert.get('rule', {}).get('level', 0)
                desc = alert.get('rule', {}).get('description')
                mitre = get_mitre(desc)
                # IN TẤT CẢ LOG LEVEL >= 3 ĐỂ  QUAN SÁT
                if lvl >= 3:
                    prefix = "[!]" if lvl >= 8 else "[-]"
                    print(f"{prefix} Level {lvl}: {desc}")

                    # LUÔN GHI NHỚ VÀO WINDOW
                    ai_handler.add_to_memory(alert)

                    # ===== FIX: detect agent stop =====
                    desc_lower = (desc or "").lower()

                    agent_stop_keywords = [
                        "agent stopped",
                        "wazuh agent stopped",
                        "ossec agent stopped",
                        "agent disconnected"
                    ]

                    is_agent_stop = any(keyword in desc_lower for keyword in agent_stop_keywords)

                    # ===== TRIGGER LOGIC =====
                    if lvl >= 8 or is_agent_stop:
                        if is_agent_stop:
                            print("    [!] AGENT STOP DETECTED")

                        print(f"    [!] TRIGGER PHÂN TÍCH CHUYÊN SÂU...")
                        decision = ai_handler.analyze(alert)
                        execute_soar_action(decision, alert)
                        write_ai_alert(alert, decision)
                        

            except Exception as e:
                print(f"[ERROR] {e}")
                continue

if __name__ == "__main__":
    monitor_log()