# main_agent.py
import os
import json
from dotenv import load_dotenv
from openai import OpenAI
from angr_tools import init_angr, explore_path, solve_input

# 1. 加载环境变量（你的 API Key）
load_dotenv()
client = OpenAI(api_key=os.getenv("DEEPSEEK_API_KEY"), base_url="https://api.deepseek.com")

# 2. 定义大模型可以调用的工具
tools = [
    {
        "type": "function",
        "function": {
            "name": "explore_path",
            "description": "驱动符号执行引擎探索程序路径。寻找包含 'Success' 的路径，并避开 'trapped' 死循环。",
            "parameters": {
                "type": "object",
                "properties": {
                    "find_str": {"type": "string", "description": "想要到达的成功标志，例如 'Success'"},
                    "avoid_str": {"type": "string", "description": "需要避开的失败标志，例如 'trapped'"}
                },
                "required": ["find_str", "avoid_str"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "solve_input",
            "description": "当探索成功找到目标路径后，调用此工具求解出具体的密码输入。",
            "parameters": {"type": "object", "properties": {}, "required": []}
        }
    }
]

# 3. 工具执行分发器
def execute_tool(name, args):
    if name == "explore_path":
        return explore_path(**args)
    elif name == "solve_input":
        return solve_input()
    return "未知工具"

# 4. ReAct 主循环
def run_agent():
    print("🤖 Agent 启动，正在分析 crackme...")
    
    # 初始化 angr
    init_msg = init_angr("./crackme")
    
    messages = [
        {"role": "system", "content": "你是一个逆向工程专家。你的任务是分析 crackme 程序并找到正确的密码。请一步步思考（Thought），调用工具（Action），并根据观察结果（Observation）继续推理。"},
        {"role": "user", "content": f"目标程序已加载。{init_msg} 请开始分析，找到包含 'Success' 的路径并求解密码。注意避开 'trapped' 死循环。"}
    ]
    
    round_count = 0
    while round_count < 5:  # 最多进行5轮对话，防止死循环
        round_count += 1
        print(f"\n--- 🧠 第 {round_count} 轮思考 ---")
        
        response = client.chat.completions.create(
            model="deepseek-chat",
            messages=messages,
            tools=tools,
            tool_choice="auto"
        )
        
        assistant_message = response.choices[0].message
        messages.append(assistant_message)
        
        # 打印大模型的思考过程（Thought）
        if assistant_message.content:
            print(f"[Thought]: {assistant_message.content}")
            
        # 如果大模型决定调用工具（Action）
        if assistant_message.tool_calls:
            for tool_call in assistant_message.tool_calls:
                func_name = tool_call.function.name
                func_args = json.loads(tool_call.function.arguments)
                print(f"[Action]: 调用工具 {func_name}，参数: {func_args}")
                
                # 执行工具并获取观察结果（Observation）
                observation = execute_tool(func_name, func_args)
                print(f"[Observation]: {observation}")
                
                messages.append({
                    "role": "tool",
                    "tool_call_id": tool_call.id,
                    "content": observation
                })
        else:
            # 如果没有调用工具，说明任务可能结束
            print("✅ Agent 认为任务已完成。")
            break

if __name__ == "__main__":
    run_agent()
