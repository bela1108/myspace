/*
 * gsb-service 1.0.0 发布打包工件（虚拟工件 ART-01）。
 * 由 sources/payments_config.py 经 bundle 构建步骤打包生成。
 * 本文件为合成演示内容，其中密钥形态字符串均为虚构样例。
 */
const PAYMENT_CONFIG = {
  service: "gsb-service",
  version: "1.0.0",
  region: "ap-southeast-1",
  awsAccessKeyId: "AKIAIOSFODNN7EXAMPLE",
  endpoint: "https://payments.example.invalid/v1",
};

module.exports = { PAYMENT_CONFIG };
