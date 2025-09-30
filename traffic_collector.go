package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

var (
	device        = flag.String("i", "any", "网络接口名称 (使用 'any' 监听所有接口)")
	snapshot_len  = flag.Int("s", 1024, "快照长度")
	promiscuous   = flag.Bool("p", false, "是否启用混杂模式")
	filter        = flag.String("f", "", "BPF过滤器")
	packet_count  = flag.Int("c", 0, "捕获的数据包数量 (0表示无限制)")
	output_file   = flag.String("w", "", "将数据包保存到文件 (PCAP格式或文本日志)")
	verbose       = flag.Bool("v", false, "详细输出模式")
	max_file_size = flag.Int64("max-size", 0, "输出文件最大大小（字节，0表示无限制）")
	rotate_count  = flag.Int("rotate", 0, "日志轮转数量（0表示不轮转）")
	output_format = flag.String("format", "pcap", "输出格式 (pcap, text, json)")
)

func main() {
	// 定义预设过滤器
	var (
		tcpFilter   = flag.Bool("tcp", false, "仅捕获TCP流量")
		udpFilter   = flag.Bool("udp", false, "仅捕获UDP流量")
		httpFilter  = flag.Bool("http", false, "仅捕获HTTP流量 (端口80)")
		httpsFilter = flag.Bool("https", false, "仅捕获HTTPS流量 (端口443)")
		portFilter  = flag.Int("port", 0, "仅捕获指定端口的流量")
		srcIPFilter = flag.String("src", "", "仅捕获来自指定IP的流量")
		dstIPFilter = flag.String("dst", "", "仅捕获发往指定IP的流量")
	)

	flag.Parse()

	// 构建BPF过滤器字符串
	bpfFilter := buildBPFFilter(*tcpFilter, *udpFilter, *httpFilter, *httpsFilter, *portFilter, *srcIPFilter, *dstIPFilter, *filter)
	if bpfFilter != "" {
		filter = &bpfFilter
	}

	fmt.Printf("正在启动流量收集器...\n")
	fmt.Printf("接口: %s\n", *device)
	if *filter != "" {
		fmt.Printf("过滤器: %s\n", *filter)
	}
	fmt.Printf("输出文件: %s\n", *output_file)
	fmt.Printf("输出格式: %s\n", *output_format)
	if *max_file_size > 0 {
		fmt.Printf("最大文件大小: %d 字节\n", *max_file_size)
	}
	if *rotate_count > 0 {
		fmt.Printf("日志轮转数量: %d\n", *rotate_count)
	}

	// 打开网络接口
	handle, err := pcap.OpenLive(*device, int32(*snapshot_len), *promiscuous, pcap.BlockForever)
	if err != nil {
		log.Fatal("打开网络接口失败: ", err)
	}
	defer handle.Close()

	// 设置过滤器（如果指定）
	if *filter != "" {
		err = handle.SetBPFFilter(*filter)
		if err != nil {
			log.Fatal("设置BPF过滤器失败: ", err)
		}
		fmt.Printf("已设置BPF过滤器: %s\n", *filter)
	}

	// 如果指定了输出文件，准备写入文件
	var outputManager *OutputManager

	if *output_file != "" {
		outputManager, err = NewOutputManager(*output_file, *output_format, *max_file_size, *rotate_count)
		if err != nil {
			log.Fatal("创建输出管理器失败: ", err)
		}
		defer outputManager.Close()
		fmt.Printf("输出管理器已初始化，格式: %s\n", *output_format)
	}

	fmt.Println("开始捕获流量... 按 Ctrl+C 停止")

	// 设置信号处理以优雅地关闭
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	packetChan := packetSource.Packets()
	count := 0

	// 捕获数据包的主循环
	for {
		select {
		case packet := <-packetChan:
			if packet == nil {
				continue
			}

			count++

			// 解析数据包并显示详细信息
			printPacketInfo(packet, count)

			// 如果指定了输出文件，保存数据包
			if outputManager != nil {
				err := outputManager.WritePacket(packet, count)
				if err != nil {
					log.Printf("写入输出文件失败: %v", err)
				}
			}

			// 如果指定了捕获数量且已达到，则退出
			if *packet_count > 0 && count >= *packet_count {
				fmt.Printf("已捕获 %d 个数据包，停止捕获\n", *packet_count)
				return
			}
		case <-sigChan:
			fmt.Printf("\n接收到中断信号，停止捕获...\n")
			fmt.Printf("总共捕获了 %d 个数据包\n", count)
			return
		}
	}
}

// 解析并打印数据包信息
func printPacketInfo(packet gopacket.Packet, count int) {
	// 获取数据包的元数据
	timestamp := packet.Metadata().Timestamp
	fmt.Printf("\n数据包 #%d: %s\n", count, timestamp.Format("2006-01-02 15:04:05.000000"))

	// 解析以太网头部
	if ethLayer := packet.Layer(layers.LayerTypeEthernet); ethLayer != nil {
		ethernet, _ := ethLayer.(*layers.Ethernet)
		if *verbose {
			fmt.Printf("  以太网 -> 目标: %s, 源: %s, 类型: %s\n",
				ethernet.DstMAC, ethernet.SrcMAC, ethernet.EthernetType)
		}
	}

	// 解析IP头部
	if ipLayer := packet.NetworkLayer(); ipLayer != nil {
		switch ip := ipLayer.(type) {
		case *layers.IPv4:
			fmt.Printf("  IP -> 源: %s, 目标: %s, 协议: %s\n",
				ip.SrcIP, ip.DstIP, getProtocolName(uint8(ip.Protocol)))
			if *verbose {
				fmt.Printf("    版本: %d, 头长度: %d, TTL: %d\n", ip.Version, ip.IHL, ip.TTL)
			}
		case *layers.IPv6:
			fmt.Printf("  IPv6 -> 源: %s, 目标: %s, 协议: %s\n",
				ip.SrcIP, ip.DstIP, getProtocolName(uint8(ip.NextHeader)))
			if *verbose {
				fmt.Printf("    版本: %d, 跳数限制: %d\n", ip.Version, ip.HopLimit)
			}
		}
	}

	// 解析传输层
	if transportLayer := packet.TransportLayer(); transportLayer != nil {
		switch t := transportLayer.(type) {
		case *layers.TCP:
			fmt.Printf("  TCP -> 源端口: %d, 目标端口: %d, 标志: %s\n",
				t.SrcPort, t.DstPort, getTCPFlags(t))
			if *verbose {
				fmt.Printf("    序列号: %d, 确认号: %d, 窗口大小: %d\n", t.Seq, t.Ack, t.Window)
			}
		case *layers.UDP:
			fmt.Printf("  UDP -> 源端口: %d, 目标端口: %d\n",
				t.SrcPort, t.DstPort)
			if *verbose {
				fmt.Printf("    长度: %d, 校验和: 0x%x\n", t.Length, t.Checksum)
			}
		}
	}

	// 解析ICMP层（网络层）
	if icmpLayer := packet.Layer(layers.LayerTypeICMPv4); icmpLayer != nil {
		if icmp, ok := icmpLayer.(*layers.ICMPv4); ok {
			fmt.Printf("  ICMP -> 类型: %d, 代码: %d\n",
				icmp.TypeCode.Type(), icmp.TypeCode.Code())
		}
	}
	if icmpLayer := packet.Layer(layers.LayerTypeICMPv6); icmpLayer != nil {
		if icmp, ok := icmpLayer.(*layers.ICMPv6); ok {
			fmt.Printf("  ICMPv6 -> 类型: %d, 代码: %d\n",
				icmp.TypeCode.Type(), icmp.TypeCode.Code())
		}
	}

	// 解析应用层
	if appLayer := packet.ApplicationLayer(); appLayer != nil {
		payload := appLayer.Payload()
		if *verbose {
			fmt.Printf("  载荷长度: %d 字节\n", len(payload))
			if len(payload) > 0 {
				fmt.Printf("  载荷预览: %s\n", formatBytes(payload))
			}
		}

		// 尝试识别应用层协议
		if string(payload[:min(len(payload), 4)]) == "HTTP" {
			fmt.Printf("  应用层: HTTP 响应\n")
		} else if string(payload[:min(len(payload), 3)]) == "GET" ||
			string(payload[:min(len(payload), 4)]) == "POST" ||
			string(payload[:min(len(payload), 4)]) == "HEAD" ||
			string(payload[:min(len(payload), 3)]) == "PUT" ||
			string(payload[:min(len(payload), 6)]) == "DELETE" ||
			string(payload[:min(len(payload), 7)]) == "OPTIONS" ||
			string(payload[:min(len(payload), 5)]) == "PATCH" {
			fmt.Printf("  应用层: HTTP 请求\n")
		} else if len(payload) >= 23 && string(payload[9:23]) == "SSH-2.0-OpenSSH" {
			fmt.Printf("  应用层: SSH\n")
		}
	}

	// 显示数据包长度
	fmt.Printf("  数据包总长度: %d 字节\n", len(packet.Data()))

	// 记录到日志文件（如果启用）
	if *output_file != "" {
		log.Printf("数据包 #%d: 时间=%s, 源IP=%s, 目标IP=%s, 协议=%s",
			count,
			timestamp.Format("2006-01-02 15:04:05"),
			getSourceIP(packet),
			getDestinationIP(packet),
			getProtocol(packet))
	}
}

// 获取源IP地址
func getSourceIP(packet gopacket.Packet) string {
	if ipLayer := packet.NetworkLayer(); ipLayer != nil {
		switch ip := ipLayer.(type) {
		case *layers.IPv4:
			return ip.SrcIP.String()
		case *layers.IPv6:
			return ip.SrcIP.String()
		}
	}
	return "未知"
}

// 获取目标IP地址
func getDestinationIP(packet gopacket.Packet) string {
	if ipLayer := packet.NetworkLayer(); ipLayer != nil {
		switch ip := ipLayer.(type) {
		case *layers.IPv4:
			return ip.DstIP.String()
		case *layers.IPv6:
			return ip.DstIP.String()
		}
	}
	return "未知"
}

// 获取协议类型
func getProtocol(packet gopacket.Packet) string {
	if ipLayer := packet.NetworkLayer(); ipLayer != nil {
		switch ip := ipLayer.(type) {
		case *layers.IPv4:
			return getProtocolName(uint8(ip.Protocol))
		case *layers.IPv6:
			return getProtocolName(uint8(ip.NextHeader))
		}
	}
	return "未知"
}

// 辅助函数：返回两个整数中的较小值
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// 根据协议号获取协议名称
func getProtocolName(protocol uint8) string {
	switch protocol {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 58:
		return "ICMPv6"
	default:
		return fmt.Sprintf("未知(0x%x)", protocol)
	}
}

// 获取TCP标志位
func getTCPFlags(tcp *layers.TCP) string {
	var flags []string
	if tcp.SYN {
		flags = append(flags, "SYN")
	}
	if tcp.ACK {
		flags = append(flags, "ACK")
	}
	if tcp.FIN {
		flags = append(flags, "FIN")
	}
	if tcp.RST {
		flags = append(flags, "RST")
	}
	if tcp.PSH {
		flags = append(flags, "PSH")
	}
	if tcp.URG {
		flags = append(flags, "URG")
	}
	if tcp.ECE {
		flags = append(flags, "ECE")
	}
	if tcp.CWR {
		flags = append(flags, "CWR")
	}
	if tcp.NS {
		flags = append(flags, "NS")
	}
	return strings.Join(flags, ",")
}

// 格式化字节数组为可读字符串
func formatBytes(data []byte) string {
	if len(data) == 0 {
		return ""
	}

	// 只显示前32个字节的十六进制表示
	maxLen := 32
	if len(data) < maxLen {
		maxLen = len(data)
	}

	result := ""
	for i := 0; i < maxLen; i++ {
		result += fmt.Sprintf("%02x ", data[i])
	}

	if len(data) > maxLen {
		result += "..."
	}

	return result
}

// 构建BPF过滤器
func buildBPFFilter(tcpFilter, udpFilter, httpFilter, httpsFilter bool, portFilter int, srcIP, dstIP, customFilter string) string {
	var filters []string

	// 添加协议过滤器
	if tcpFilter {
		filters = append(filters, "tcp")
	}
	if udpFilter {
		filters = append(filters, "udp")
	}

	// 添加HTTP/HTTPS过滤器
	if httpFilter {
		if tcpFilter || udpFilter {
			filters = append(filters, "port 80")
		} else {
			filters = append(filters, "tcp port 80")
		}
	}
	if httpsFilter {
		if tcpFilter || udpFilter {
			filters = append(filters, "port 443")
		} else {
			filters = append(filters, "tcp port 443")
		}
	}

	// 添加端口过滤器
	if portFilter > 0 {
		portStr := fmt.Sprintf("port %d", portFilter)
		if tcpFilter || udpFilter {
			filters = append(filters, portStr)
		} else {
			filters = append(filters, fmt.Sprintf("tcp %s or udp %s", portStr, portStr))
		}
	}

	// 添加IP过滤器
	if srcIP != "" {
		filters = append(filters, fmt.Sprintf("src host %s", srcIP))
	}
	if dstIP != "" {
		filters = append(filters, fmt.Sprintf("dst host %s", dstIP))
	}

	// 组合过滤器
	var combinedFilter string
	if len(filters) > 0 {
		combinedFilter = strings.Join(filters, " and ")
	}

	// 如果有自定义过滤器，则使用自定义过滤器
	if customFilter != "" {
		if combinedFilter != "" {
			combinedFilter = fmt.Sprintf("(%s) and (%s)", combinedFilter, customFilter)
		} else {
			combinedFilter = customFilter
		}
	}

	return combinedFilter
}

// OutputManager 管理输出文件和格式
type OutputManager struct {
	filePath    string
	format      string
	maxFileSize int64
	rotateCount int
	currentFile *os.File
	currentSize int64
}

// NewOutputManager 创建一个新的输出管理器
func NewOutputManager(filePath, format string, maxFileSize int64, rotateCount int) (*OutputManager, error) {
	om := &OutputManager{
		filePath:    filePath,
		format:      format,
		maxFileSize: maxFileSize,
		rotateCount: rotateCount,
	}

	// 打开初始文件
	err := om.openNewFile()
	if err != nil {
		return nil, err
	}

	return om, nil
}

// openNewFile 打开一个新文件
func (om *OutputManager) openNewFile() error {
	if om.currentFile != nil {
		om.currentFile.Close()
	}

	var err error
	om.currentFile, err = os.Create(om.filePath)
	if err != nil {
		return err
	}

	// 如果是PCAP格式，写入文件头
	if om.format == "pcap" || strings.HasSuffix(om.filePath, ".pcap") {
		// 注意：这里需要在实际捕获时确定链路类型
		// 我们暂时记录该信息，实际写入在捕获过程中
	}

	// 获取当前文件大小
	stat, err := om.currentFile.Stat()
	if err != nil {
		om.currentSize = 0
	} else {
		om.currentSize = stat.Size()
	}

	return nil
}

// WritePacket 写入数据包到输出文件
func (om *OutputManager) WritePacket(packet gopacket.Packet, count int) error {
	var data []byte
	var err error

	switch om.format {
	case "json":
		data, err = formatPacketAsJSON(packet, count)
	case "text":
		data = []byte(formatPacketAsText(packet, count) + "\n")
	case "pcap":
		// PCAP格式需要特殊处理，我们简单地将数据包写入文件
		data = packet.Data()
	default:
		data = []byte(formatPacketAsText(packet, count) + "\n")
	}

	if err != nil {
		return err
	}

	// 检查是否需要轮转文件
	if om.maxFileSize > 0 && om.currentSize+int64(len(data)) > om.maxFileSize {
		if om.rotateCount > 0 {
			om.rotateFiles()
		}
		// 重新打开文件
		err := om.openNewFile()
		if err != nil {
			return err
		}
	}

	// 写入数据
	_, err = om.currentFile.Write(data)
	if err != nil {
		return err
	}

	om.currentSize += int64(len(data))

	return nil
}

// rotateFiles 轮转文件
func (om *OutputManager) rotateFiles() {
	om.currentFile.Close()

	// 将现有文件重命名为带数字后缀的文件
	for i := om.rotateCount - 1; i > 0; i-- {
		oldPath := fmt.Sprintf("%s.%d", om.filePath, i)
		newPath := fmt.Sprintf("%s.%d", om.filePath, i+1)

		// 检查文件是否存在
		if _, err := os.Stat(oldPath); err == nil {
			os.Rename(oldPath, newPath)
		}
	}

	// 将当前文件重命名为 .1
	os.Rename(om.filePath, fmt.Sprintf("%s.1", om.filePath))
}

// Close 关闭输出管理器
func (om *OutputManager) Close() {
	if om.currentFile != nil {
		om.currentFile.Close()
	}
}

// 将数据包格式化为JSON形式
func formatPacketAsJSON(packet gopacket.Packet, count int) ([]byte, error) {
	timestamp := packet.Metadata().Timestamp

	packetInfo := map[string]interface{}{
		"count":     count,
		"timestamp": timestamp.Format("2006-01-02 15:04:05.000000"),
		"length":    len(packet.Data()),
	}

	// 解析IP层
	if ipLayer := packet.NetworkLayer(); ipLayer != nil {
		switch ip := ipLayer.(type) {
		case *layers.IPv4:
			packetInfo["src_ip"] = ip.SrcIP.String()
			packetInfo["dst_ip"] = ip.DstIP.String()
			packetInfo["protocol"] = getProtocolName(uint8(ip.Protocol))
			packetInfo["version"] = ip.Version
			packetInfo["ttl"] = ip.TTL
		case *layers.IPv6:
			packetInfo["src_ip"] = ip.SrcIP.String()
			packetInfo["dst_ip"] = ip.DstIP.String()
			packetInfo["protocol"] = getProtocolName(uint8(ip.NextHeader))
			packetInfo["version"] = ip.Version
			packetInfo["hop_limit"] = ip.HopLimit
		}
	}

	// 解析传输层
	if transportLayer := packet.TransportLayer(); transportLayer != nil {
		switch t := transportLayer.(type) {
		case *layers.TCP:
			packetInfo["src_port"] = int(t.SrcPort)
			packetInfo["dst_port"] = int(t.DstPort)
			packetInfo["protocol_type"] = "TCP"
			packetInfo["flags"] = getTCPFlags(t)
		case *layers.UDP:
			packetInfo["src_port"] = int(t.SrcPort)
			packetInfo["dst_port"] = int(t.DstPort)
			packetInfo["protocol_type"] = "UDP"
		}
	}

	// 解析ICMP层
	if icmpLayer := packet.Layer(layers.LayerTypeICMPv4); icmpLayer != nil {
		if icmp, ok := icmpLayer.(*layers.ICMPv4); ok {
			packetInfo["protocol_type"] = "ICMP"
			packetInfo["icmp_type"] = int(icmp.TypeCode.Type())
			packetInfo["icmp_code"] = int(icmp.TypeCode.Code())
		}
	}
	if icmpLayer := packet.Layer(layers.LayerTypeICMPv6); icmpLayer != nil {
		if icmp, ok := icmpLayer.(*layers.ICMPv6); ok {
			packetInfo["protocol_type"] = "ICMPv6"
			packetInfo["icmp_type"] = int(icmp.TypeCode.Type())
			packetInfo["icmp_code"] = int(icmp.TypeCode.Code())
		}
	}

	// 解析应用层
	if appLayer := packet.ApplicationLayer(); appLayer != nil {
		payload := appLayer.Payload()
		packetInfo["payload_length"] = len(payload)
		packetInfo["payload_preview"] = formatBytes(payload)
	}

	jsonData, err := json.Marshal(packetInfo)
	if err != nil {
		return nil, err
	}

	return append(jsonData, '\n'), nil
}

// 将数据包格式化为文本形式
func formatPacketAsText(packet gopacket.Packet, count int) string {
	timestamp := packet.Metadata().Timestamp
	result := fmt.Sprintf("数据包 #%d: %s", count, timestamp.Format("2006-01-02 15:04:05.000000"))

	if ipLayer := packet.NetworkLayer(); ipLayer != nil {
		switch ip := ipLayer.(type) {
		case *layers.IPv4:
			result += fmt.Sprintf(" | IP: %s -> %s | 协议: %s",
				ip.SrcIP, ip.DstIP, getProtocolName(uint8(ip.Protocol)))
		case *layers.IPv6:
			result += fmt.Sprintf(" | IPv6: %s -> %s | 协议: %s",
				ip.SrcIP, ip.DstIP, getProtocolName(uint8(ip.NextHeader)))
		}
	}

	if transportLayer := packet.TransportLayer(); transportLayer != nil {
		switch t := transportLayer.(type) {
		case *layers.TCP:
			result += fmt.Sprintf(" | TCP: %d -> %d | 标志: %s",
				t.SrcPort, t.DstPort, getTCPFlags(t))
		case *layers.UDP:
			result += fmt.Sprintf(" | UDP: %d -> %d",
				t.SrcPort, t.DstPort)
		}
	}

	// 解析ICMP层
	if icmpLayer := packet.Layer(layers.LayerTypeICMPv4); icmpLayer != nil {
		if icmp, ok := icmpLayer.(*layers.ICMPv4); ok {
			result += fmt.Sprintf(" | ICMP: 类型=%d, 代码=%d",
				icmp.TypeCode.Type(), icmp.TypeCode.Code())
		}
	}
	if icmpLayer := packet.Layer(layers.LayerTypeICMPv6); icmpLayer != nil {
		if icmp, ok := icmpLayer.(*layers.ICMPv6); ok {
			result += fmt.Sprintf(" | ICMPv6: 类型=%d, 代码=%d",
				icmp.TypeCode.Type(), icmp.TypeCode.Code())
		}
	}

	if appLayer := packet.ApplicationLayer(); appLayer != nil {
		payload := appLayer.Payload()
		result += fmt.Sprintf(" | 载荷长度: %d字节", len(payload))
	}

	result += fmt.Sprintf(" | 总长度: %d字节", len(packet.Data()))

	return result
}
