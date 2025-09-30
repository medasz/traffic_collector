# 流量收集器使用文档

## 概述

流量收集器是一个用Go语言开发的网络流量捕获和分析工具，使用gopacket库来捕获、解析和记录网络数据包。该工具设计用于网络监控、流量分析和安全测试，支持多种过滤选项和输出格式。

## 功能特性

- 捕获所有网络接口的流量（或指定接口）
- 支持TCP、UDP、ICMP等多种协议解析
- 提供丰富的BPF过滤器功能
- 支持多种输出格式（PCAP、文本、JSON）
- 文件轮转功能，防止日志文件过大
- 详细的协议分析和日志输出

## 安装和编译

### 环境要求
- Go 1.16 或更高版本
- Windows、Linux 或 macOS 操作系统
- 管理员权限（用于网络捕获）

### 编译步骤
```bash
# 克隆或下载源代码
go mod tidy
go build -o traffic_collector
```

## 命令行参数

```bash
-i string
    网络接口名称 (使用 'any' 监听所有接口) (默认值 "any")
-s int
    快照长度 (默认值 1024)
-p
    是否启用混杂模式
-f string
    BPF过滤器
-c int
    捕获的数据包数量 (0表示无限制)
-w string
    将数据包保存到文件 (PCAP格式或文本日志)
-v
    详细输出模式
-format string
    输出格式 (pcap, text, json) (默认值 "pcap")
-max-size int
    输出文件最大大小（字节，0表示无限制）
-rotate int
    日志轮转数量（0表示不轮转）

# 过滤选项
-tcp
    仅捕获TCP流量
-udp
    仅捕获UDP流量
-http
    仅捕获HTTP流量 (端口80)
-https
    仅捕获HTTPS流量 (端口443)
-port int
    仅捕获指定端口的流量
-src string
    仅捕获来自指定IP的流量
-dst string
    仅捕获发往指定IP的流量
```

## 使用示例

### 1. 基本流量捕获
```bash
# 捕获所有接口的流量
./traffic_collector -i any

# 捕获特定接口的流量
./traffic_collector -i eth0
```

### 2. 使用过滤器
```bash
# 仅捕获HTTP流量
./traffic_collector -http

# 仅捕获特定端口的流量
./traffic_collector -port 443

# 仅捕获来自特定IP的流量
./traffic_collector -src 192.168.1.100

# 使用BPF过滤器
./traffic_collector -f "tcp port 80 or tcp port 443"
```

### 3. 输出到文件
```bash
# 保存为PCAP格式（用于Wireshark等工具）
./traffic_collector -w capture.pcap

# 保存为文本格式
./traffic_collector -format text -w traffic.txt

# 保存为JSON格式
./traffic_collector -format json -w traffic.json
```

### 4. 高级功能
```bash
# 捕获固定数量的数据包
./traffic_collector -c 100 -w limited_capture.pcap

# 限制文件大小并启用轮转
./traffic_collector -w traffic.log -max-size 1000000 -rotate 5

# 启用详细输出模式
./traffic_collector -v -w detailed_capture.pcap
```

## 输出格式说明

### PCAP格式
- 兼容Wireshark、tcpdump等标准网络分析工具
- 保存原始数据包，可用于深入分析

### 文本格式
- 人类可读的格式，包含数据包基本信息
- 包括时间戳、源IP/目标IP、协议、端口等信息

### JSON格式
- 结构化数据，便于程序处理
- 包含详细的数据包解析信息

## 安全注意事项

- 该工具需要网络捕获权限，通常需要管理员权限运行
- 请确保在合法授权范围内使用该工具
- 捕获的网络数据可能包含敏感信息，应妥善处理
- 仅在测试环境或获得明确授权的网络中使用

## 常见问题

### Q: 程序无法运行，提示权限错误
A: 在Linux/macOS上使用sudo，在Windows上以管理员身份运行。

### Q: 找不到网络接口
A: 使用`ip addr`（Linux）或`ipconfig`（Windows）命令确认接口名称。

### Q: 数据包捕获不完整
A: 尝试增加快照长度（-s参数）或启用混杂模式（-p参数）。

### Q: 输出文件过大
A: 使用-max-size和-rotate参数启用文件轮转功能。

## 性能优化建议

- 仅捕获必要的流量，使用过滤器减少数据量
- 在高流量环境下考虑限制捕获数量（-c参数）
- 合理设置快照长度以平衡细节和性能
- 使用专门的存储设备保存大量捕获数据

## 技术支持

如果遇到问题或需要进一步的帮助，请检查：
- Go语言版本是否符合要求
- 网络接口是否存在且可访问
- 是否有足够的权限运行程序
- 是否有防火墙或安全软件阻止了网络访问

该工具已通过基本功能测试，但仍建议在生产环境使用前先在测试环境中验证功能。