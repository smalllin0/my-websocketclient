#ifndef MY_WEBSOCKETCLIENT_H_
#define MY_WEBSOCKETCLIENT_H_

#include "sys/_stdint.h"
#include <string>
#include <functional>
#include "AsyncClient.h"

#define CONFIG_FRAME_PARSE_BUFFER   1024    // 帧预分配缓冲区
#define CONFIG_MAX_FRAME_SIZE       16384   // 最大处理帧长度

#define WS_FIN              0x80
#define WS_MASK             0x80
#define WS_OPCODE_CONT      0x0
#define WS_OPCODE_TEXT      0x1
#define WS_OPCODE_BINARY    0x2
#define WS_OPCODE_CLOSE     0x8
#define WS_OPCODE_PING      0x9
#define WS_OPCODE_PONG      0xA

#define WS_PAYLOAD_LEN_16   126
#define WS_PAYLOAD_LEN_64   127



class MyWebsocketClient {
private:

enum ParseState : uint8_t {
    WS_PARSE_HEAD,
    WS_PARSE_PAYLOAD
};
enum WSClientState : uint8_t {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    CLOSING
};
enum WSCloseReason : uint16_t {
    NORMAL_CLOSURE      = 1000,     // 正常关闭
    GOING_AWAY          = 1001,     // 端点离开（如浏览器关闭）
    PROTOCOL_ERROR      = 1002,     // 协议错误
    UNSUPPORTED_DATA    = 1003,     // 不支持的数据类型
    INVALID_FRAME_PAYLOAD = 1007,   // 无效的帧数据
    POLICY_VIOLATION    = 1008,     // 违反策略
    MESSAGE_TO_BIG      = 1009,     // 消息太大
    INTERNAL_ERROR      = 1011      // 服务器内部错误
};
struct WSMessage {
    uint8_t*    data;
    size_t      length;
    bool        isBinary;
};
struct WSFrame {
    uint8_t fin:1;
    uint8_t rsv1:1;
    uint8_t rsv2:1;
    uint8_t rsv3:1;
    uint8_t opcode:4;
    uint8_t mask:1;
    uint8_t payload_len:7;
    uint64_t    extended_payload_len;
    uint8_t     masking_key[4];       
    std::vector<uint8_t> payload;
};

using WSConnectHandler = std::function<void(bool success)>;
using WSMessageHandler = std::function<void(const WSMessage& message)>;
using WSCloseHandler   = std::function<void(WSCloseReason reason, const std::string& message)>;
using WSErrorHandler   = std::function<void(const std::string& error)>;

public:
    MyWebsocketClient();
    ~MyWebsocketClient();

    bool Connect(const std::string& host) {
        return Connect(host, 80);
    }
    bool Connect(ip_addr_t& addr, uint16_t port, const std::string& path="/");
    bool Connect(const std::string& host, uint16_t port, const std::string& path="/");
    void Disconnect(WSCloseReason reason = WSCloseReason::NORMAL_CLOSURE, const std::string& msg = "");
    bool SendText(const std::string& text);
    bool SendBinary(const uint8_t* data, size_t len);
    bool SendPing(const std::string& msg = "");

    bool IsConnected() const { return state_ == WSClientState::CONNECTED; }
    WSClientState GetState() const { return state_; }
    const std::string& GetHost() const { return host_; }
    uint16_t GetPort() const { return port_; }

    void OnConnect(std::function<void(bool success)> callback) {
        on_connect_ = callback;
    }
    void OnMessage(std::function<void(const WSMessage& message)> callback) {
        on_message_ = callback;
    }
    void OnClose(std::function<void(WSCloseReason reason, const std::string& message)> callback) {
        on_close_ = callback;
    }
    void OnError(std::function<void(const std::string& error)> callback) {
        on_error_ = callback;
    }

    void SetPingInterval(uint32_t ms) {
        pingInterval_ = ms;
    }
    void SetPongTimeout(uint32_t ms) {
        pongTimeout_ = ms;
    }
    void SetMaxMessageSize(size_t size) {
        maxMessageSize_ = size;
    }
    void SetAutoPong(bool enable) {
        autoPong_ = enable;
    }
    void setSubProtocol(const std::string& protocol) {
        subProtocol_ = protocol;
    }
    void SetHeaders(const std::vector<std::pair<std::string, std::string>>& headers) {
        headers_ = headers;
    }

private:
    void HandleTCPConnected(AsyncClient* client);
    bool SendHandshake();
    void SendCloseFrame(WSCloseReason code, const std::string& reason);
    bool SendFrame(const WSFrame& frame);
    void AssembleFrame(const WSFrame& frame, std::vector<uint8_t>& output);
    void ChangeState(WSClientState state) {
        state_ = state;
    }
    void StopPingTimer();
    void HandleTCPDisconnected();
    void HandleTCPError(err_t error);
    void HandleTCPData(void* data, size_t len);
    bool ParseHandshake();
    bool ValidateWebSocketAccept(const std::string& accept_key);
    void StartPingTimer();
    bool ParseFrame(const uint8_t* data, size_t len);
    void ProcessFrame(const WSFrame& frame);
    void ProcessCloseFrame(const WSFrame& frame);
    std::string GenerateWebsocketKey();


    std::string     parseBuffer_;       // 解析缓存
    WSClientState   state_{WSClientState::DISCONNECTED};
    AsyncClient*    client_{nullptr};

    std::string     host_;
    uint16_t        port_{80};
    std::string     path_;
    std::string     subProtocol_;
    std::vector<std::pair<std::string, std::string>> headers_;

    std::string     websocketKey_;
    bool            expectingHandshakeResponse_{false};

    ParseState      parseState_{ParseState::WS_PARSE_HEAD};
    size_t          frameParseState_{0};
    WSFrame         currentFrame_;
    size_t          frameBytesNeeded_{0};

    TimerHandle_t   pingTimer_{nullptr};
    TimerHandle_t   pongTimer_{nullptr};
    uint32_t        lastPongTime_;
    uint32_t        pingInterval_{30000};
    uint32_t        pongTimeout_{10000};

    size_t          maxMessageSize_{16384};
    bool            autoPong_{true};

    WSConnectHandler    on_connect_;
    WSMessageHandler    on_message_;
    WSCloseHandler      on_close_;
    WSErrorHandler      on_error_;
};

#endif