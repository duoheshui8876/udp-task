import socket
import sys
import struct
import time
import pandas as pd

#通过命令行方式指定 serverIP 和 serverPort
if len(sys.argv) < 3:
    print("Usage: python udpclient.py <serverIP> <serverPort>")
    sys.exit(1)

SERVER_IP = sys.argv[1]
SERVER_PORT = int(sys.argv[2])
SERVER_ADDR = (SERVER_IP, SERVER_PORT)

#填入学号后四位数字
STUDENT_ID_LAST_4 = 2126
STUDENT_ID_HASH = STUDENT_ID_LAST_4 ^ 0x5A3C

# 协议常量
HEADER_FORMAT = "!B I H H"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)

#应用层固定“发送窗口”大小为 400 字节
WINDOW_SIZE = 400
TIMEOUT = 0.3  #设定固定超时时间 300ms

# 创建客户端 UDP socket
client_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
client_socket.settimeout(TIMEOUT)

# 用于统计和生成日志的数据结构
log_records = []
rtt_list = []
total_packets_sent_count = 0  # 记录实际发送的udp包总数


#自动记录运行日志文件函数
def log_event(event_type, seq, info=""):
    current_time = time.time()
    time_str = time.strftime("%H:%M:%S", time.localtime(current_time))
    # 转换为带毫秒的时间戳字符串，便于后续与 Wireshark 互证
    full_time_str = f"{time_str}.{int((current_time % 1) * 1000):03d}"
    log_line = f"[{full_time_str}] {event_type} | Seq/Ack: {seq} | {info}"
    print(log_line)
    log_records.append(log_line)


# 阶段一：模拟 TCP “连接建立”
print("--- [Stage 1] Initiating Handshake ---")
handshake_header = struct.pack(HEADER_FORMAT, 1, 0, 0, STUDENT_ID_HASH)

while True:
    try:
        log_event("SEND_HANDSHAKE", 0, "Requesting connection")
        client_socket.sendto(handshake_header, SERVER_ADDR)

        data, addr = client_socket.recvfrom(1024)
        msg_type, _, _, _ = struct.unpack(HEADER_FORMAT, data[:HEADER_SIZE])

        if msg_type == 2:
            print("[Handshake] Successfully connected to server!\n")
            break
        elif msg_type == 9:
            print("[Handshake Failed] Server rejected Student ID verification.")
            sys.exit(1)
    except socket.timeout:
        print("[Handshake Timeout] Retrying connection...")

# 阶段二：数据准备

# 模拟要发送的数据包，按实验要求简化：每次固定发 80 字节，最多一次发 5 个
#总共发送 30 个 UDP 数据包
TOTAL_PACKETS = 30
packet_data_payloads = [f"Payload Data Block Number {i:02d} ".encode('utf-8').ljust(80, b'X') for i in
                        range(TOTAL_PACKETS)]

# 预先计算好每个包的绝对字节边界
packets_info = []
current_base = 0
for i in range(TOTAL_PACKETS):
    p_len = len(packet_data_payloads[i])
    packets_info.append({
        'id': i + 1,
        'seq': current_base,
        'len': p_len,
        'payload': packet_data_payloads[i]
    })
    current_base += p_len

# 阶段三：GBN 滑动窗口数据传输

print("--- [Stage 3] Starting GBN Data Transmission ---")
window_base = 0  # 窗口左边界
next_seq_num = 0  # 下一个待发送的字节序号

# 追踪发送记录用于计算 RTT
send_times = {}

while window_base < packets_info[-1]['seq'] + packets_info[-1]['len']:

    # 1. 发送窗口内还未发送的数据包
    while next_seq_num < window_base + WINDOW_SIZE:
        # 查找下一个字节序号对应的包
        next_pkt = next(item for item in packets_info if item['seq'] == next_seq_num) if any(
            item['seq'] == next_seq_num for item in packets_info) else None

        if next_pkt is None:
            break  # 所有数据包已投递进发送流

        # 打包数据
        header = struct.pack(HEADER_FORMAT, 3, next_pkt['seq'], next_pkt['len'], STUDENT_ID_HASH)
        packet = header + next_pkt['payload']

        #按要求格式化打印发送状态
        log_event("SEND_DATA", next_pkt['seq'],
                  f"Packet #{next_pkt['id']} (Bytes {next_pkt['seq']}~{next_pkt['seq'] + next_pkt['len']})")

        send_times[next_pkt['seq']] = time.time()
        client_socket.sendto(packet, SERVER_ADDR)
        total_packets_sent_count += 1

        next_seq_num += next_pkt['len']
        if next_seq_num >= packets_info[-1]['seq'] + packets_info[-1]['len']:
            break

    # 2. 接收服务器的确认并处理超时
    try:
        data, addr = client_socket.recvfrom(1024)
        msg_type, ack_seq, _, _ = struct.unpack(HEADER_FORMAT, data[:HEADER_SIZE])

        if msg_type == 4:  # 收到累计 ACK
            # 查找触发该 ACK 的原始发包序号
            acked_pkt_seq = ack_seq - 80

            if acked_pkt_seq in send_times:
                #计算本次交互的 RTT 与获取系统时间
                rtt = (time.time() - send_times[acked_pkt_seq]) * 1000  # 转为 ms
                rtt_list.append(rtt)
                server_time_str = time.strftime("%H:%M:%S", time.localtime(time.time()))

                #收到响应时打印指定格式
                log_event("RCV_ACK", ack_seq,
                          f"Server confirmed up to byte {ack_seq}. RTT: {rtt:.2f} ms | ServerTime: {server_time_str}")
            else:
                log_event("RCV_ACK", ack_seq, f"Server confirmed up to byte {ack_seq} (Cumulative)")

            #收到更高级的 ACK 时，窗口向右滑动
            if ack_seq > window_base:
                window_base = ack_seq

    except socket.timeout:
        #发生超时，触发重传
        print(f"\n[Timeout!] {int(TIMEOUT * 1000)}ms passed. Resending window from Byte {window_base}...")

        # 将下一个发送序号回退到窗口左边界，迫使其全部重传
        next_seq_num = window_base

        # 找到引起超时的那个包编号用于打印
        timeout_pkt = next(item for item in packets_info if item['seq'] == window_base)
        log_event("TIMEOUT_RETRANSMIT", window_base, f"Resending from Packet #{timeout_pkt['id']}")
        print("")

# 阶段四： 将运行日志存入本地磁盘

with open("run_log.txt", "w", encoding="utf-8") as f:
    for line in log_records:
        f.write(line + "\n")
print("\n[Log] run_log.txt generated successfully.")

# 阶段五：使用 pandas 进行汇总分析统计

print("\n" + "=" * 20 + " 【汇总】 信息 " + "=" * 20)
# 计算丢包率：1 - (期望发的30个包 / 实际发包含重传的总包数)
loss_rate = (1 - (TOTAL_PACKETS / total_packets_sent_count)) * 100
print(
    f"● 丢包率: {loss_rate:.2f}% (计算公式: (实际发送数{total_packets_sent_count} - 目标数{TOTAL_PACKETS}) / 实际发送数)")

if rtt_list:
    df_rtt = pd.DataFrame(rtt_list, columns=['RTT'])
    # 利用 pandas 强大的内置聚合函数完成统计
    max_rtt = df_rtt['RTT'].max()
    min_rtt = df_rtt['RTT'].min()
    mean_rtt = df_rtt['RTT'].mean()
    std_rtt = df_rtt['RTT'].std()

    print(f"● 整个过程中的最大 RTT: {max_rtt:.2f} ms")
    print(f"● 整个过程中的最小 RTT: {min_rtt:.2f} ms")
    print(f"● 整个过程中的平均 RTT: {mean_rtt:.2f} ms")
    print(f"● RTT 的标准差: {std_rtt:.2f} ms")
else:
    print("● 未能成功收集到 RTT 数据。")
print("=" * 54)

client_socket.close()