import os
import urllib.parse
import numpy as np
from scapy.utils import PcapReader
from scapy.layers.inet import IP, TCP, UDP

# ==================== 配置参数 ====================
# 1. 路径配置（已改为你的绝对路径）
# 如果你的文件在资源管理器中有类似 .pcap 的后缀，请记得在文件名末尾加上
PCAP_PATH = r"E:\数据集\非游戏\直播（非游戏）4.pcap"  
OUTPUT_PATH = "test.npz"

# 2. 会话切分与过滤参数
TIME_THRESHOLD = 10.0                # 会话超时间隔（秒），超过此时间视为新会话
MIN_PACKETS = 100                     # 会话最少数据包数量。少于这个数量的会话将被丢弃
# =================================================

def get_session_key(pkt):
    """提取五元组作为会话ID，并判断方向"""
    if IP in pkt:
        src_ip, dst_ip = pkt[IP].src, pkt[IP].dst
        proto = pkt[IP].proto
        
        if proto == 6 and TCP in pkt: 
            src_port, dst_port = pkt[TCP].sport, pkt[TCP].dport
        elif proto == 17 and UDP in pkt: 
            src_port, dst_port = pkt[UDP].sport, pkt[UDP].dport
        else:
            src_port, dst_port = 0, 0
            
        # 排序以确保双向流量（A->B 和 B->A）具有相同的会话Key
        if (src_ip, src_port) > (dst_ip, dst_port):
            return (dst_ip, src_ip, dst_port, src_port, proto), -1.0  # 反向包，乘数为 -1
        else:
            return (src_ip, dst_ip, src_port, dst_port, proto), 1.0   # 正向包，乘数为 1
    return None, None

def process_pcap(pcap_path, time_threshold, min_packets):
    print("开始流式解析 PCAP 文件，请稍候...")
    # print("由于文件较大（10G），此过程将持续一段时间，脚本正以低内存模式安全运行...\n")
    
    # 存储活跃会话状态
    active_sessions = {}
    final_sessions = []
    
    # 计数器
    total_pkts = 0
    discarded_sessions_count = 0
    
    with PcapReader(pcap_path) as pcap_reader:
        for pkt in pcap_reader:
            if IP not in pkt:
                continue
                
            total_pkts += 1
            if total_pkts % 100000 == 0:
                print(f"已扫描 {total_pkts} 个数据包...")

            sk, direction_sign = get_session_key(pkt)
            if not sk:
                continue
                
            current_time = float(pkt.time)
            
            if sk in active_sessions:
                session = active_sessions[sk]
                # 检查时间间隔是否超过阈值
                if current_time - session["last_time"] > time_threshold:
                    # 超过阈值，检查旧会话包数量是否达标，达标则留存
                    if len(session["packets"]) >= min_packets:
                        final_sessions.append(session["packets"])
                    else:
                        discarded_sessions_count += 1
                        
                    # 无论旧会话是否被丢弃，当前包都要作为新会话的起点（相对时间归 0）
                    active_sessions[sk] = {
                        "last_time": current_time,
                        "start_time": current_time,
                        "packets": [0.0] 
                    }
                else:
                    # 未超过阈值，计算相对时间并结合方向符号
                    rel_time = current_time - session["start_time"]
                    signed_time = direction_sign * rel_time
                    
                    # 防止由于浮点数计算出现 -0.00 的情况
                    if signed_time == 0.0:
                        signed_time = 0.0
                        
                    session["packets"].append(round(signed_time, 2))
                    session["last_time"] = current_time
            else:
                # 首次创建会话
                active_sessions[sk] = {
                    "last_time": current_time,
                    "start_time": current_time,
                    "packets": [0.0]
                }
                
    # 文件读取完毕，处理剩余仍在活跃列表中的会话
    for session in active_sessions.values():
        if len(session["packets"]) >= min_packets:
            final_sessions.append(session["packets"])
        else:
            discarded_sessions_count += 1
        
    print(f"\n[解析完成]")
    print(f"总共扫描有效数据包: {total_pkts} 个")
    print(f"成功提取有效会话: {len(final_sessions)} 个")
    print(f"过滤掉的碎片化会话 (包数 < {min_packets}): {discarded_sessions_count} 个")
    return final_sessions

def save_to_npz(sessions, output_path):
    print("\n开始构建并压缩保存为 npz 文件...")
    # 转换为 object 类型的 numpy 数组以应对不等长的会话序列
    X = np.array(sessions, dtype=object)
    y = np.zeros(len(X), dtype=np.int32) # 标签全为 0
    
    np.savez_compressed(output_path, X=X, y=y)
    print(f"【成功】数据已保存！")
    print(f"保存路径: {output_path}")
    print(f"数据形状 X: {X.shape}, y: {y.shape}")

if __name__ == "__main__":
    # 处理路径中的 URL 编码（例如将 %20 自动转换为 Windows 识别的空格）
    # 如果你的文件夹名字本来就叫 "%20" 字符，请将下面两行代码注释掉
    PCAP_PATH = urllib.parse.unquote(PCAP_PATH)
    OUTPUT_PATH = urllib.parse.unquote(OUTPUT_PATH)

    # 路径存在性检查
    if not os.path.exists(PCAP_PATH):
        raise FileNotFoundError(
            f"错误：找不到输入的 PCAP 文件，请检查绝对路径是否正确或文件后缀是否存在。\n"
            f"当前尝试解析的路径: {PCAP_PATH}"
        )
        
    output_dir = os.path.dirname(OUTPUT_PATH)
    if output_dir and not os.path.exists(output_dir):
        os.makedirs(output_dir)
        print(f"提示：已自动创建输出目录 {output_dir}")

    # 1. 执行流式提取
    raw_sessions = process_pcap(PCAP_PATH, TIME_THRESHOLD, MIN_PACKETS)
    
    # 2. 如果找到了有效会话，则保存数据
    if len(raw_sessions) > 0:
        save_to_npz(raw_sessions, OUTPUT_PATH)
    else:
        print("\n警告：未提取到任何满足条件的有效会话，未生成 npz 文件。请尝试调小 MIN_PACKETS 或调大 TIME_THRESHOLD。")