#include "my_WebsocketClient.h"
#include "esp_log.h"
#include "mbedtls/sha1.h"
#include "mbedtls/base64.h"
#include "my_sysInfo.h"
#include "lwip/dns.h"


#define TAG "MyWebsocketClient"
#define WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

MyWebsocketClient::MyWebsocketClient()
{
    parseBuffer_.reserve(512);
}

MyWebsocketClient::~MyWebsocketClient()
{
    Disconnect();
    if (pingTimer_) {
        xTimerDelete(pingTimer_, 0);
    }
    if (pongTimer_) {
        xTimerDelete(pongTimer_, 0);
    }
}

bool MyWebsocketClient::Connect(const std::string& host, uint16_t port, const std::string& path)
{
    host_ = host;
    ip_addr_t ip = {};
    auto err = dns_gethostbyname(host.c_str(), &ip, nullptr, nullptr);

    if (err == ERR_OK) {
        return Connect(ip, port, path);
    }
    return false;
}

bool MyWebsocketClient::Connect(ip_addr_t& addr, uint16_t port, const std::string& path)
{
    if (state_ != WSClientState::DISCONNECTED) {
        ESP_LOGW(TAG, "Websocket client state invalid, maybe is already connected or connecting.");
        return false;
    }

    if (host_.empty()) {
        char ip[32];
        host_ = ipaddr_ntoa_r(&addr, ip, 32);
    }
    port_ = port;
    path_ = path;

    client_ = new AsyncClient();
    if (!client_) {
        ESP_LOGE(TAG, "Failed to create tcp client.");
        return false;
    }

    client_->set_connected_event_handler([](void* arg, AsyncClient* client){
        auto* self = (MyWebsocketClient*)arg;
        self->HandleTCPConnected(client);
    }, this);
    client_->set_data_received_handler([](void* arg, void* data, size_t len){
        auto* self = (MyWebsocketClient*)arg;
        self->HandleTCPData(data, len);
    }, this);
    client_->set_disconnected_event_handler([](void* arg){
        auto* self = (MyWebsocketClient*)arg;
        ESP_LOGW(TAG, "断开了");

        self->HandleTCPDisconnected();
    }, this);
    client_->set_error_event_handler([](void* arg, err_t error) {
        auto* self = (MyWebsocketClient*)arg;
        self->HandleTCPError(error);
    }, this);

    websocketKey_ = GenerateWebsocketKey();
    ChangeState(WSClientState::CONNECTING);

    if (!client_->connect(addr, port)) {
        ESP_LOGE(TAG, "TCP connection failed.");
        ChangeState(WSClientState::DISCONNECTED);
        delete client_;
        client_ = nullptr;
        return false;
    }

    return true;
}

/// @brief 连接建立成功事件处理回调
void MyWebsocketClient::HandleTCPConnected(AsyncClient* client)
{
    expectingHandshakeResponse_ = true;
    ESP_LOGI(TAG, "TCP connected, sending websocket handshake");

    if (!SendHandshake()) {
        ESP_LOGE(TAG, "Failed to send handshake.");
        Disconnect(WSCloseReason::PROTOCOL_ERROR, "Handshake failed");
        return;
    }
}

/// @brief 发送握手消息
/// @return 发送成功返回true
bool MyWebsocketClient::SendHandshake()
{
    auto size = 256 + path_.length() + host_.length() + websocketKey_.length() + subProtocol_.length();
    std::string request;
    request.reserve(size);

    request.append("GET ");
    request.append(path_);
    request.append(" HTTP/1.1\r\n");

    request.append("Host: ");
    request.append(host_);
    request.append(":");
    request.append(std::to_string(port_));
    request.append("\r\n");

    request.append("Upgrade: websocket\r\n");
    request.append("Connection: Upgrade\r\n");
    request.append("Sec-WebSocket-Key: ");
    request.append(websocketKey_);
    request.append("\r\n");
    request.append("Sec-WebSocket-Version: 13\r\n");

    if (!subProtocol_.empty()) {
        request.append("Sec-WebSocket-Protocol: ");
        request.append(subProtocol_);
        request.append("\r\n");
    }

    for (const auto& header : headers_) {
        request.append(header.first);
        request.append(": ");
        request.append(header.second);
        request.append("\r\n");
    }
    request.append("\r\n");

    auto len = request.length();
    return (client_->write(request.data(), len) == len);
}

/// @brief 断开连接
/// @param reason 断开状态码
/// @param msg 断开消息
void MyWebsocketClient::Disconnect(WSCloseReason reason, const std::string& msg)
{
    if (state_ == WSClientState::DISCONNECTED) {
        return;
    }

    if (state_ == WSClientState::CONNECTED) {
        SendCloseFrame(reason, msg);
        ChangeState(WSClientState::CLOSING);
    } else {
        if (client_) {
            client_->close();
            delete client_;
            client_ = nullptr;
        }
        ChangeState(WSClientState::DISCONNECTED);
        host_.clear();
    }

    StopPingTimer();
}

/// @brief 发送关闭帧
/// @param code 关闭状态码
/// @param reason 关闭原因
void MyWebsocketClient::SendCloseFrame(WSCloseReason code, const std::string& reason)
{
    WSFrame frame;
    frame.fin = 1;
    frame.opcode = WS_OPCODE_CLOSE;
    frame.mask = 1;

    // 添加状态码（大端序）
    std::vector<uint8_t> payload;
    payload.push_back((code >> 8) & 0xff);
    payload.push_back(code & 0xff);

    if (!reason.empty()) {
        if (reason.length() > 125 -2) {
            ESP_LOGW(TAG, "Close frame reason to long (reason=%d, max=123), It will be ignore.", reason.length());
        } else {
            payload.insert(payload.end(), reason.begin(), reason.end());
        }
    }

    frame.payload = payload;
    auto tmp = esp_random();
    frame.masking_key[0] = tmp & 0xff; tmp >>= 8;
    frame.masking_key[1] = tmp & 0xff; tmp >>= 8;
    frame.masking_key[2] = tmp & 0xff; tmp >>= 8;
    frame.masking_key[3] = tmp & 0xff;

    SendFrame(frame);
}

/// @brief 发送websocket帧
/// @param frame 结构化帧
/// @return 发送成功返回true
bool MyWebsocketClient::SendFrame(const WSFrame& frame)
{
    std::vector<uint8_t> buffer;
    
    AssembleFrame(frame, buffer);
    if (buffer.empty()) {
        return false;
    }

    return client_->write(buffer.data(), buffer.size()) == buffer.size();
}

/// @brief 将结构化的websocket帧组装为流式帧
/// @param frame 结构帧
/// @param output 流式帧
void MyWebsocketClient::AssembleFrame(const WSFrame& frame, std::vector<uint8_t>& output)
{
    output.clear();

    uint8_t byte1 = (frame.fin ? WS_FIN : 0) | (frame.opcode & 0x0f);
    output.push_back(byte1);

    uint8_t byte2 = (frame.mask ? WS_MASK : 0);
    auto payload_size = frame.payload.size();
    if (payload_size <= 125) {
        byte2 |= payload_size;
        output.push_back(byte2);
    } else if (payload_size <= 65535) {
        byte2 |= WS_PAYLOAD_LEN_16;
        output.push_back(byte2);
        output.push_back((payload_size >> 8) & 0xff);  // 网络大端序
        output.push_back(payload_size & 0xff);
    } else {
        byte2 |= WS_PAYLOAD_LEN_64;
        output.push_back(byte2);
        for (int i = 7; i >= 0; i--) {
            output.push_back((payload_size >> (i * 8)) & 0xff); // 网络大端序
        }
    }

    if (frame.mask) {
        output.insert(output.end(), frame.masking_key, frame.masking_key + 4);
        std::vector<uint8_t> masked_payload = frame.payload;
        auto size = masked_payload.size();
        for (size_t i = 0; i < size; i++) {
            masked_payload[i] ^= frame.masking_key[i & 0x03];
        }
        output.insert(output.end(), masked_payload.begin(), masked_payload.end());
    } else {
        output.insert(output.end(), frame.payload.begin(), frame.payload.end());
    }
}

/// @brief 停止ping、pong定时器
void MyWebsocketClient::StopPingTimer()
{
    if (pingTimer_) {
        xTimerStop(pingTimer_, 0);
    }
    if (pongTimer_) {
        xTimerStop(pongTimer_, 0);
    }
}

/// @brief TCP连接断开事件处理回调
void MyWebsocketClient::HandleTCPDisconnected()
{
    ESP_LOGE(TAG, "连接断开");
    StopPingTimer();
    if (state_ != WSClientState::DISCONNECTED) {
        ChangeState(WSClientState::DISCONNECTED);
        if (on_close_) {
            on_close_(WSCloseReason::GOING_AWAY, "connection lost");
        }
        delete client_;
        client_ = nullptr;
    }
}

/// @brief TCP错误事件处理回调
void MyWebsocketClient::HandleTCPError(err_t error)
{
    ESP_LOGE(TAG, "TCP error: %s", esp_err_to_name(error));
    if (state_ != WSClientState::DISCONNECTED) {
        ChangeState(WSClientState::DISCONNECTED);
        if (on_error_) {
            on_error_("TCP connection error");
        }
    }
}

/// @brief TCP数据到达处理回调
void MyWebsocketClient::HandleTCPData(void* data, size_t len)
{
    const auto* buffer = static_cast<const uint8_t*>(data);
    size_t step = 0;
    if (expectingHandshakeResponse_) {
        auto buffer_len = parseBuffer_.length();
        parseBuffer_.append((char*)data, len);
        auto index = parseBuffer_.find("\r\n\r\n");
        if (index != std::string::npos) {
            if (ParseHandshake()) {
                expectingHandshakeResponse_ = false;
                ChangeState(WSClientState::CONNECTED);
                StartPingTimer();
                if (on_connect_) {
                    on_connect_(true);
                }
            }
            parseBuffer_.clear();
            step = index + 4 - buffer_len;
            buffer += step;
            len -= step;
        } else {
            return;
        }
    }

    if (len > 0) {
        ParseFrame(buffer, len);
    }
}

/// @brief 解析握手数据
/// @return 握手成功返回true
bool MyWebsocketClient::ParseHandshake()
{
    auto space1 = parseBuffer_.find(' ');
    if (space1 == std::string::npos) {
        return false;
    }
    auto space2 = parseBuffer_.find(' ', space1 + 1);
    if (space2 == std::string::npos) {
        return false;
    }
    auto end = parseBuffer_.find('\r', space2 + 1);
    if (end == std::string::npos) {
        return false;
    }
    auto protocol = parseBuffer_.substr(0, space1);
    auto code = parseBuffer_.substr(space1 + 1, space2 - space1 - 1);
    auto info = parseBuffer_.substr(space2 + 1, end - space2 - 1);

    if (!((code == "101") && (info == "Switching Protocols")) &&
        ((protocol == "HTTP/1.1") || (protocol.find("HTTP/2") != std::string::npos))) {
            ESP_LOGE(TAG, "Invalid handshake: %s", parseBuffer_.c_str());
            return false;
    }
    if (parseBuffer_.find("Upgrade: websocket") == std::string::npos || 
        parseBuffer_.find("Connection: Upgrade") == std::string::npos) {
            ESP_LOGE(TAG, "Missing required headers in handshake");
            return false;
    }


    std::string accept_key;
    auto start = parseBuffer_.find("Sec-WebSocket-Accept:");
    if (start != std::string::npos) {
        auto end = parseBuffer_.find("\r\n", start + 21);
        if (end == std::string::npos) {
            ESP_LOGE(TAG, "Invalid Response");
            return false;
        }
        auto index = start + 21;
        while (index < end && (parseBuffer_[index] == ' ' || parseBuffer_[index] == '\t')) index++;

        accept_key = parseBuffer_.substr(index, end - index);
    }

    if (accept_key.empty()) {
        ESP_LOGE(TAG, "Missing Sec-WebSocket-Accept header.");
        return false;
    }

    if (!ValidateWebSocketAccept(accept_key)) {
        ESP_LOGE(TAG, "Invalid Sec-WebSocket-Accept.");
        return false;
    }

    return true;
}

/// @brief 验证握手密钥
bool MyWebsocketClient::ValidateWebSocketAccept(const std::string& accept_key) 
{
    std::string combined = websocketKey_ + WS_GUID;

    uint8_t sha1_hash[20];
    mbedtls_sha1((const unsigned char*)combined.c_str(), combined.length(), sha1_hash);

    char expected_base64[33];
    size_t output_len = 0;
    auto ret = mbedtls_base64_encode(
                (unsigned char*)expected_base64, 
                sizeof(expected_base64), 
                &output_len, 
                sha1_hash, 
                sizeof(sha1_hash)
            );
    if (ret != 0) {
        ESP_LOGE(TAG, "Base64 encode failed: %d", ret);
        return false;
    }

    return accept_key == std::string(expected_base64, output_len);
}

/// @brief 启动ping定时器
void MyWebsocketClient::StartPingTimer()
{
    if (pingInterval_ == 0) {
        return;
    }

    if (!pingTimer_) {
        pingTimer_ = xTimerCreate(
            "WS ping timer",
            pdMS_TO_TICKS(pingInterval_),
            pdTRUE,
            this,
            [](TimerHandle_t timer){
                auto* self = (MyWebsocketClient*)pvTimerGetTimerID(timer);
                if (self->state_ == WSClientState::CONNECTED) {
                    self->SendPing("Hello");
                    if (self->pongTimer_) {
                        xTimerStart(self->pongTimer_, 0);
                    }
                }
            }
        );
    }

    if (pingTimer_) {
        xTimerStart(pingTimer_, 0);
    }

    if (pongTimeout_ > 0 && !pongTimer_) {
        pongTimer_ = xTimerCreate(
            "WS Pong Timer",
            pdMS_TO_TICKS(pongTimeout_),
            pdFALSE,
            this,
            [](TimerHandle_t timer){
                auto* self = (MyWebsocketClient*)pvTimerGetTimerID(timer);
                if (SystemInfo::Timeout(self->lastPongTime_, self->pongTimeout_)) {
                    ESP_LOGW(TAG, "Pong timeout, disconnecting");
                    self->Disconnect(WSCloseReason::GOING_AWAY, "Pong timeout");
                }
            }
        );
    }
}

/// @brief 从指定的数据中尝试解析出一帧数据
/// @param data 
/// @param len 
/// @param bytes_consumed 
/// @return 解析失败返回false,解析成功/未完成解析返回true
bool MyWebsocketClient::ParseFrame(const uint8_t* data, size_t len)
{
    while (len > 0) {
        if (parseState_ == ParseState::WS_PARSE_HEAD) {
            auto frameHeadBufferLen = parseBuffer_.length();
            auto total_len = len + frameHeadBufferLen;
    
            // 获取帧长信息字节
            uint8_t second_byte = 0;
            if (frameHeadBufferLen) {
                // 存在缓存的关部信息
                second_byte = frameHeadBufferLen == 1 ? data[0] : (uint8_t)parseBuffer_[1];
            } else if (len >= 2) {
                second_byte = data[1];
            }

            // 判断是否完整的帧头，获取数据的真实起始地址
            if (((total_len >= 2)&&((second_byte & 0x7f) < 126)&&((second_byte & 0x80) == 0))   // 126长度以下无掩码
            || ((total_len >= 6)&&((second_byte & 0x7f) < 126))                                 // 126长度以下
            || ((total_len >= 4)&&((second_byte & 0x7f) == 126)&&((second_byte & 0x80) == 0))   // 扩展长度2位，无掩码
            || ((total_len >= 6)&&((second_byte & 0x7f) == 126))                                // 扩展长度2位
            || ((total_len >= 10)&&((second_byte & 0x7f) == 127)&&((second_byte & 0x80) == 0))  // 扩展长度8位，无掩码
            || ((total_len >= 14)&&((second_byte & 0x7f) == 127))) {                            // 扩展长度8位                        
            
                auto first_byte = frameHeadBufferLen ? parseBuffer_[0] : data[0];
                currentFrame_.fin = (first_byte & WS_FIN) ? 1 : 0;
                currentFrame_.rsv1 = (first_byte & 0x40) ? 1 : 0;
                currentFrame_.rsv2 = (first_byte & 0x20) ? 1 : 0;
                currentFrame_.rsv3 = (first_byte & 0x10) ? 1 : 0;
                currentFrame_.opcode = (first_byte & 0x0f);
                currentFrame_.mask = second_byte & WS_MASK;
                if (currentFrame_.mask) {
                    ESP_LOGE(TAG, "Server sent masked frame.");
                    Disconnect(WSCloseReason::PROTOCOL_ERROR, "Server must not mask frames");
                    return false;
                }
                currentFrame_.payload_len = second_byte & 0x7f;

                if (currentFrame_.payload_len == WS_PAYLOAD_LEN_64) {
                    // 解析长度
                    uint8_t tmp[8] = {0};
                    if (frameHeadBufferLen <= 2) { // 长度从data解析
                        memcpy(tmp, data + 2 - frameHeadBufferLen, 8);
                    } else if (frameHeadBufferLen < 9) {
                        memcpy(tmp, parseBuffer_.data() + 2, frameHeadBufferLen - 2);
                        memcpy(tmp + frameHeadBufferLen - 2, data, 8 - (frameHeadBufferLen - 2));
                    } else {
                        memcpy(tmp, parseBuffer_.data() + 2, 8);
                    }
                    currentFrame_.extended_payload_len = (tmp[0]<<56 | tmp[1]<<48 | tmp[2]<<40 | tmp[3]<<32 |
                        tmp[4]<<24 | tmp[5]<<16 | tmp[6]<<8 | tmp[7]);

                    if (currentFrame_.extended_payload_len > maxMessageSize_ || 
                        currentFrame_.payload.size() > maxMessageSize_) {
                            ESP_LOGE(TAG, "Frame too long, max=%d", maxMessageSize_);
                            Disconnect(WSCloseReason::MESSAGE_TO_BIG);
                    }

                    // 变换长度
                    auto step = 10 - frameHeadBufferLen;
                    data += step;
                    len -= step;
                } else if (currentFrame_.payload_len == WS_PAYLOAD_LEN_16) {
                    // 解析长度
                    if (frameHeadBufferLen <= 2) {
                        currentFrame_.extended_payload_len = data[2 - frameHeadBufferLen] << 8 | data[3 - frameHeadBufferLen];
                    } else if (frameHeadBufferLen == 3) {
                        currentFrame_.extended_payload_len = parseBuffer_[2] << 8 | data[0];
                    } else {
                        currentFrame_.extended_payload_len = parseBuffer_[2] << 8 | parseBuffer_[3];
                    }

                    auto step = 4 - frameHeadBufferLen;
                    data += step;
                    len -= step;
                } else {
                    currentFrame_.extended_payload_len = currentFrame_.payload_len;

                    auto step = 2 - frameHeadBufferLen;
                    data += step;
                    len -= step;
                }
                parseState_ = ParseState::WS_PARSE_PAYLOAD;

            } else {
                // 保存不完整的帧头
                parseBuffer_.append((const char*)data, len);  
            }
        }
        
        if (parseState_ == ParseState::WS_PARSE_PAYLOAD) {
            auto available = std::min((size_t)(currentFrame_.extended_payload_len - currentFrame_.payload.size()), len);
            currentFrame_.payload.insert(currentFrame_.payload.end(), data, data + available);
            std::string data;
            data.assign((char*)currentFrame_.payload.data(), currentFrame_.payload.size());

            if (currentFrame_.fin) {
                if (currentFrame_.payload.size() == currentFrame_.extended_payload_len) {
                    // 帧结束了
                    ProcessFrame(currentFrame_);
                    currentFrame_.payload.clear();
                    parseBuffer_.clear();
                    parseState_ = ParseState::WS_PARSE_HEAD;
                } else if (currentFrame_.payload.size() > currentFrame_.extended_payload_len) {
                    Disconnect(WSCloseReason::PROTOCOL_ERROR);
                    ESP_LOGE(TAG, "WebSocket Frame parse failed.");
                    parseState_ = ParseState::WS_PARSE_HEAD;
                }
            } else {
                // 继续帧--从头开始解帧
                parseState_ = ParseState::WS_PARSE_HEAD;
            }
            data += available;
            len -= available;
        }
    }
    return true;
}

/// @brief 处理帧消息
void MyWebsocketClient::ProcessFrame(const WSFrame& frame)
{
    switch (frame.opcode) {
      case WS_OPCODE_TEXT:
      case WS_OPCODE_BINARY:
        if (on_message_) {
            WSMessage msg = {
                .data = (uint8_t*)frame.payload.data(),
                .length = frame.payload.size(),
                .isBinary = (frame.opcode == WS_OPCODE_BINARY)
            };
            on_message_(msg);
            std::string str;
            str.assign((char*)msg.data, msg.length);
            ESP_LOGW(TAG, "MSG: %s", str.c_str());
        }
        break;
      case WS_OPCODE_PING:
        if (autoPong_) {
            WSFrame pong;
            pong.fin = 1;
            pong.opcode = WS_OPCODE_PONG;
            pong.mask = 1;
            pong.payload = frame.payload;

            auto tmp = esp_random();
            pong.masking_key[0] = tmp & 0xff; tmp >>= 8;
            pong.masking_key[1] = tmp & 0xff; tmp >>= 8;
            pong.masking_key[2] = tmp & 0xff; tmp >>= 8;
            pong.masking_key[3] = tmp & 0xff;
            SendFrame(pong);
        }
        break;
      case WS_OPCODE_PONG:
        lastPongTime_ = SystemInfo::GetMsSinceStart();
        break;
      case WS_OPCODE_CLOSE:
        ProcessCloseFrame(frame);
        break;
      default:
        ESP_LOGW(TAG, "Unsupport opcode: %d", frame.opcode);
        break;
    }
}


/// @brief 处理关闭帧消息
void MyWebsocketClient::ProcessCloseFrame(const WSFrame& frame)
{
    auto code = WSCloseReason::NORMAL_CLOSURE;
    std::string reason;

    if (frame.payload.size() >= 2) {
        code = static_cast<WSCloseReason>(frame.payload[0]<<8 | frame.payload[1]);

        if (frame.payload.size() > 2) {
            reason.assign(reinterpret_cast<const char*>(frame.payload.data() + 2), frame.payload.size() - 2);
        }
    }

    SendCloseFrame(code, reason);
    if (client_) {
        client_->close();
    }
    if (on_close_) {
        on_close_(code, reason);
    }
}


std::string MyWebsocketClient::GenerateWebsocketKey() 
{
    uint32_t random[4];
    for (int i = 0; i < 4; i++) {
        random[i] = esp_random();
    }

    char base64[33];
    size_t output_len = 0;
    auto ret = mbedtls_base64_encode((unsigned char*)base64, sizeof(base64), &output_len,
        (uint8_t*)random, sizeof(random));

    if (ret != 0) {
        ESP_LOGE(TAG, "Generate websocket key failed.");
        return "";
    }

    return std::string(base64, output_len);
}


bool MyWebsocketClient::SendPing(const std::string& msg)
{
    if (state_ != WSClientState::CONNECTED) {
        return false;
    }

    WSFrame frame;
    frame.fin = 1;
    frame.opcode = WS_OPCODE_PING;
    frame.mask = 1;

    auto len = msg.length();
    if (len) {
        frame.payload.assign(msg.data(), msg.data() + len);
    }
    auto tmp = esp_random();
    frame.masking_key[0] = tmp & 0xff; tmp >>= 8;
    frame.masking_key[1] = tmp & 0xff; tmp >>= 8;
    frame.masking_key[2] = tmp & 0xff; tmp >>= 8;
    frame.masking_key[3] = tmp & 0xff;
    lastPongTime_ = SystemInfo::GetMsSinceStart();
    return SendFrame(frame);
}

/// @brief 这里有问题，帧长
/// @param text 
/// @return 
bool MyWebsocketClient::SendText(const std::string& text)
{
    if (state_ != WSClientState::CONNECTED) {
        return false;
    }

    auto len = text.length();
    if (len >= 126) {
        ESP_LOGE(TAG, "Text too long.");        //............还需要继续支持
        return false;
    }

    WSFrame frame;
    frame.fin = 1;
    frame.opcode = WS_OPCODE_TEXT;
    frame.mask = 1;
    frame.payload_len = text.length();
    frame.payload.assign(text.begin(), text.end());
    auto tmp = esp_random();
    frame.masking_key[0] = tmp & 0xff; tmp >>= 8;
    frame.masking_key[1] = tmp & 0xff; tmp >>= 8;
    frame.masking_key[2] = tmp & 0xff; tmp >>= 8;
    frame.masking_key[3] = tmp & 0xff;

    return SendFrame(frame);
}

bool MyWebsocketClient::SendBinary(const uint8_t* data, size_t len)
{
    if (state_ != WSClientState::CONNECTED) {
        return false;
    }

    WSFrame frame;
    frame.fin = 1;
    frame.opcode = WS_OPCODE_BINARY;
    frame.mask = 1;
    frame.payload_len = len;
    frame.payload.assign(data, data + len);
    auto tmp = esp_random();
    frame.masking_key[0] = tmp & 0xff; tmp >>= 8;
    frame.masking_key[1] = tmp & 0xff; tmp >>= 8;
    frame.masking_key[2] = tmp & 0xff; tmp >>= 8;
    frame.masking_key[3] = tmp & 0xff;

    return SendFrame(frame);
}

