idf_component_register(
    SRCS 
        "./my_WebsocketClient.cc"
    INCLUDE_DIRS 
        "include"
    REQUIRES 
        "mbedtls"
)