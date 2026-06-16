#!/usr/bin/env bash
# FlowMiner AC 部署包冒烟测试
# 默认从 flowminer_ac/ 目录下运行；自动定位 ../flowminer_vpn_model。
# 也可指定：./smoke_test.sh <model_dir>
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DEFAULT_MODEL_DIR="$SCRIPT_DIR/../flowminer_vpn_model"
MODEL_DIR="${1:-$DEFAULT_MODEL_DIR}"
SERVICE_SCRIPT="$SCRIPT_DIR/../flowminer_service.py"

if [ ! -f "$SERVICE_SCRIPT" ]; then
  echo "ERROR: 找不到 $SERVICE_SCRIPT"
  exit 1
fi
if [ ! -d "$MODEL_DIR" ]; then
  echo "ERROR: 模型目录不存在: $MODEL_DIR"
  echo "用法: $0 [path_to_model_dir]"
  exit 1
fi

echo "=== 1. 检查模型文件 ==="
for f in flowminer_vpn_binary.pt model_config.json feature_schema.json \
         label_map.json normalizer.pkl threshold.json; do
  if [ ! -f "$MODEL_DIR/$f" ]; then
    echo "ERROR: $MODEL_DIR/$f 不存在"
    exit 1
  fi
  echo "  ✓ $f"
done

echo ""
echo "=== 2. 模型健康检查（smoke test）==="
python "$SERVICE_SCRIPT" --model_dir "$MODEL_DIR" --smoke_test

echo ""
echo "=== 冒烟测试通过 ==="
