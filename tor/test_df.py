import os
import json
import time
import torch
import random
import argparse
import numpy as np
import warnings

# 从同目录下的 DF.py 导入模型骨架
from DF import DF  

warnings.filterwarnings("ignore")

# 设置固定随机种子，保证前向传播的一致性
fix_seed = 2024
random.seed(fix_seed)
torch.manual_seed(fix_seed)
np.random.seed(fix_seed)

parser = argparse.ArgumentParser(description="DF Model Tor Traffic Open-World Inference")
parser.add_argument("--test_file", type=str, default="test.npz", help="需要盲测的未知流量 .npz 文件")
parser.add_argument("--pth_file", type=str, default="max_f1.pth", help="训练好的模型权重 .pth 文件")
parser.add_argument("--device", type=str, default="cuda" if torch.cuda.is_available() else "cpu", help="运行设备 [cpu, cuda]")
parser.add_argument("--seq_len", type=int, default=5000, help="输入模型的固定序列长度")
parser.add_argument("--batch_size", type=int, default=256, help="批处理大小")
parser.add_argument("--output_file", type=str, default="tor_predictions.json", help="预测结果保存路径")

args = parser.parse_args()
device = torch.device(args.device)

# 核心配置：由于训练时只识别两类，这里直接硬编码锁定为 2 类
NUM_CLASSES = 2 

print(f"==================================================")
print(f" 🌐 开放世界 Tor 流量智能识别引擎启动")
print(f" 运行设备: {device} | 识别模式: 二分类 (Tor / 正常)")
print(f"==================================================")

# 1. 基础路径检查
if not os.path.exists(args.test_file):
    raise FileNotFoundError(f"【错误】未在当前目录下找到待测数据 '{args.test_file}'，请将未知流量数据放入同目录。")
if not os.path.exists(args.pth_file):
    raise FileNotFoundError(f"【错误】未在当前目录下找到权重文件 '{args.pth_file}'。")

# 2. 读取 X 数据 (盲测模式，完全不需要 test.npz 中包含标签 y)
print(f"--> 正在读取未知流量数据: {args.test_file}")
raw_data = np.load(args.test_file, allow_pickle=True)
X_raw = raw_data['X']

# 3. 数据规范化与特征转换
print(f"--> 正在对数据包序列进行 {args.seq_len} 长度规范化与方向特征（DIR）转换...")
X_processed = []
for seq in X_raw:
    if isinstance(seq, str):
        seq = [float(i) for i in seq.split(',') if i.strip()]
        
    # 转换为经典一维方向特征：正包(上行)为 1.0, 反包(下行)为 -1.0
    seq_dir = [1.0 if val >= 0 else -1.0 for val in seq]
    
    # 长度对齐：多于 5000 截断，少于 5000 补 0.0
    if len(seq_dir) >= args.seq_len:
        X_processed.append(seq_dir[:args.seq_len])
    else:
        X_processed.append(seq_dir + [0.0] * (args.seq_len - len(seq_dir)))

X_tensor = torch.tensor(X_processed, dtype=torch.float32)
print(f"[数据统计]: 待分析的未知流量样本总数 = {X_tensor.shape[0]}")

# 创建只打包 X 数据的迭代器
dataset = torch.utils.data.TensorDataset(X_tensor)
test_iter = torch.utils.data.DataLoader(dataset, batch_size=args.batch_size, shuffle=False)

# 4. 初始化模型并加载二分类权重
print(f"--> 正在加载本地 DF 架构并注入二分类权重...")
model = DF(NUM_CLASSES)
model.load_state_dict(torch.load(args.pth_file, map_location=device, weights_only=True))
model.to(device)
model.eval()

# 5. 执行盲测推理
print(f"--> 正在进行网络指纹前向传播计算...")
all_predictions = []

start_time = time.time()
with torch.no_grad():
    for batch in test_iter:
        batch_X = batch[0].to(device)
        
        # 适配一维卷积的单通道维度 (Batch, 1, 5000)
        if len(batch_X.shape) == 2:
            batch_X = batch_X.unsqueeze(1)
            
        outputs = model(batch_X)
        
        # 取对数概率最大的类别 (0 或 1)
        _, predicted = torch.max(outputs, 1)
        all_predictions.extend(predicted.cpu().numpy().tolist())

end_time = time.time()

# 6. 统计与结果导出
tor_count = all_predictions.count(1)
normal_count = all_predictions.count(0)

# 将结果映射为人类易读的文字标签
labels_map = {1: "Tor 匿名流量", 0: "正常网络流量"}
results_list = [
    {"sample_index": i, "predicted_code": pred, "result": labels_map[pred]}
    for i, pred in enumerate(all_predictions)
]

with open(args.output_file, 'w', encoding='utf-8') as f:
    json.dump(results_list, f, indent=4, ensure_ascii=False)

print(f"\n=================== 盲测分析完成 ===================")
print(f"  分析样本总数: {len(all_predictions)} 个  |  耗时: {end_time - start_time:.2f} 秒")
print(f"  🔍 识别到 [ Tor 流量 ]: {tor_count} 个")
print(f"  ✅ 识别到 [ 正常流量 ]: {normal_count} 个")
print(f"  详细识别报告已成功导出至: {args.output_file}")
print(f"==================================================")

# 打印前 10 个样本的直观预测样例
print("\n[前 10 个流量样本预测结果直观示例]:")
for i in range(min(10, len(all_predictions))):
    code = all_predictions[i]
    print(f" 流量样本 #{i:02d} ----> 模型识别结果为: 【 {labels_map[code]} 】")