# 1.0.38 已完成

- 自动发现内嵌模块多来源：assets/lspatch、assets/vector、cache/lspatch/<pkg>（排除 origin）；hash 命名内嵌 apk 用 PackageManager.getPackageArchiveInfo 延迟解析。
- 日志/状态/隐藏包清单读取改为原始字节读取，绕过被 shield hook 的 readLine（导出日志不再出现 # 行）。
- 隐藏包分词支持中文逗号「，」和顿号「、」，# 注释整行/行内注释跳过；UI 文案改为「每行一个，或用英文逗号分隔」。
- 「复制状态」只复制短状态头（不含日志），「导出日志」文件包含完整状态+日志。

# 1.0.37 已完成

- 隐藏模块/隐藏包总开关（files/qeb_hide_packages_enabled.txt，默认开，只旁路隐藏包与 PackageManager 包查询拦截）
- 状态页「隐藏模块 / 隐藏包」区块（开关 + 多行自定义清单 + 保存 + 强停重启提示）
- 自动发现 LSPatch 内嵌模块（assets/lspatch/modules/*.apk）
- 辅助 App「模块扫描器」(:scanner 模块，扫描已安装 Xposed/LSPatch 模块 + 内嵌模块，一键复制包名)
