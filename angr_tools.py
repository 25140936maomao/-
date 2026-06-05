# angr_tools.py
import angr
import claripy

# 全局变量，保存当前的 angr 项目状态
project = None
simgr = None

def init_angr(binary_path):
    """初始化 angr 项目"""
    global project, simgr
    project = angr.Project(binary_path, auto_load_libs=False)
    simgr = project.factory.simulation_manager()
    return "angr 初始化成功，已加载目标程序。"

def explore_path(find_str="Success", avoid_str="trapped"):
    """
    工具1：受控探索。让 angr 去寻找包含 find_str 的路径，避开 avoid_str 的路径。
    """
    global simgr
    if not simgr:
        return "错误：请先初始化 angr！"
    
    # 寻找包含特定字符串的内存地址
    find_addrs = []
    avoid_addrs = []
    
    # 遍历程序中的字符串寻找目标
    for addr, section in project.loader.main_object.sections_map.items():
        try:
            data = project.loader.memory.load(addr, len(find_str))
            if find_str.encode() in data:
                # 找到引用该字符串的代码地址（简化处理，直接用字符串搜索）
                pass
        except:
            pass
            
    # 使用 angr 的内置字符串查找功能
    try:
        find_addr = project.kb.call_manager.find_string(find_str)
        if find_addr:
            find_addrs.append(find_addr)
    except:
        pass

    # 如果没找到精确地址，我们让 angr 探索所有路径，并在状态中检查输出
    simgr.explore(find=lambda s: find_str.encode() in s.posix.dumps(1), 
                  avoid=lambda s: avoid_str.encode() in s.posix.dumps(1))
    
    if simgr.found:
        return f"探索成功！找到了 {len(simgr.found)} 条到达 '{find_str}' 的路径。"
    else:
        return f"探索失败，未能找到包含 '{find_str}' 的路径。当前活跃路径数: {len(simgr.active)}"

def solve_input():
    """
    工具2：输入求解。从到达成功路径的状态中，提取出 stdin 的输入。
    """
    global simgr
    if not simgr or not simgr.found:
        return "错误：还没有找到成功路径，无法求解！"
    
    found_state = simgr.found[0]
    # 求解标准输入 (stdin) 的内容
    solution = found_state.posix.dumps(0).decode('utf-8', errors='ignore')
    return f"🎉 求解成功！正确的密码是: {solution}"
