import socket
import sys
import struct
import random

# 支持命令行传参获取端口
if len(sys.argv) < 2:
    print("Usage: python udpserver.py <serverPort>")
    sys.exit(1)

SERVER_PORT = int(sys.argv[1])
SERVER_IP = "0.0.0.0"  # 监听所有网卡

# 创建 UDP Socket
server_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server_socket.bind((SERVER_IP, SERVER_PORT))

print(f"[Server] UDP Server started on port {SERVER_PORT}...")

# 报文解析常量定义
HEADER_FORMAT = "!B I H H"  # type(1B), seq_num(4B), data_len(2B), student_id_hash(2B)
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)

# 丢包率自定义
DROP_RATE = 0.2

# GBN 状态变量
expected_seq = 0  # 期待接收到的下一个字节序号
connected = False

while True:
    try:
        data, client_address = server_socket.recvfrom(2048)

        # 基础校验：长度不足首部大小则忽略
        if len(data) < HEADER_SIZE:
            continue

        # 解包首部
        msg_type, seq_num, data_len, sid_hash = struct.unpack(HEADER_FORMAT, data[:HEADER_SIZE])
        payload = data[HEADER_SIZE:HEADER_SIZE + data_len]

        # 阶段一：连接建立与验证

        if msg_type == 1:  # 连接请求
            print(f"\n[Handshake] Received connection request from {client_address}")
            # 验证学号哈希：再次 XOR 0x5A3C 应该得到原学号后4位
            original_id = sid_hash ^ 0x5A3C
            if 0 <= original_id <= 9999:
                print(f"[Handshake] Student ID Check Passed. Decrypted ID lower 4 digits: {original_id}")
                # 发送连接接受报文
                response_header = struct.pack(HEADER_FORMAT, 2, 0, 0, sid_hash)
                server_socket.sendto(response_header, client_address)
                connected = True
                expected_seq = 0  # 重置接收序列号
                print("[Handshake] Connection established!")
            else:
                #若不合法，拒绝连接并打印错误信息
                print(f"[Handshake Error] Invalid Student ID Hash: {sid_hash}, Decrypted: {original_id}. Refused.")
                response_header = struct.pack(HEADER_FORMAT, 9, 0, 0, 0)  # 9代表拒绝
                server_socket.sendto(response_header, client_address)
            continue

        # 阶段二：数据传输阶段，模拟随机丢包

        if msg_type == 3:  # 数据报文
            if not connected:
                print("[Warning] Received data before handshake.")
                continue

            # 模拟随机丢包
            if random.random() < DROP_RATE:
                #在应用层程序中模拟、制造丢包场景
                print(f"[Dropped] Simulated packet drop for Seq: {seq_num}")
                continue  # 假装没收到，不响应

            # GBN 接收端，每次只能接收期待的那个 UDP 数据包
            if seq_num == expected_seq:
                print(f"[Receive] Successfully received Expected Seq: {seq_num} ({data_len} bytes)")
                # 更新期待接收的下一个字节序号
                expected_seq += data_len

                #对多个报文采用累计确认方式的响应报文
                # 返回当前的 expected_seq，告诉客户端在该序号之前的数据都已正确接收
                ack_header = struct.pack(HEADER_FORMAT, 4, expected_seq, 0, sid_hash)
                server_socket.sendto(ack_header, client_address)
            else:
                # 收到乱序包，直接丢弃，并重发当前期待位置的累计 ACK
                print(f"[Order Error] Received Seq: {seq_num}, but Expected: {expected_seq}. Discarded.")
                ack_header = struct.pack(HEADER_FORMAT, 4, expected_seq, 0, sid_hash)
                server_socket.sendto(ack_header, client_address)

    except KeyboardInterrupt:
        print("\n[Server] Shutting down.")
        break

server_socket.close()