# nopeday

**哪些已知漏洞与这台电脑有关？补丁装好之前该做什么？**

[English](../README.md) | [한국어](README.ko.md) | [日本語](README.ja.md) | 中文 | [Español](README.es.md)

如今 AI 发现漏洞的速度已经超过人们阅读的速度。大公司有专门的团队，而只有一台服务器的店铺、诊所、作坊或小办公室往往没有
安全负责人。nopeday 就是想帮助他们：一条命令，一份简短易懂的清单，以及接下来该输入什么。它是免费的，以后也一直免费。

名字的含义：0-day 应该变成 nope-day。

## 安装

需要 Linux 和 Python 3.11 或更高版本（[uv](https://docs.astral.sh/uv/) 会自动下载合适的 Python）。在 Windows 上可在 WSL 中运行，但只能看到 Linux 一侧。

```console
$ uv tool install git+https://github.com/rlawltnrj/nopeday
$ nopeday                          # 检查这台电脑，并显示首先要做的事
$ nopeday check CVE-2026-140097    # 详细查看一个漏洞，包括已公布的临时办法
```

首次扫描最多下载 350 MB 的公开清单，之后每次不到一分钟。检查只读取，不更改、不攻击、不测试任何东西。
只有 `nopeday fix` 会做出更改：它在终端中逐个询问 apt、nvm、conda 等的更新，只运行您回答“是”的那些。可能影响网站或项目的更新
（WordPress、Composer、容器等）只显示命令。

此外还有 `nopeday scan --all`（全部详情）、`nopeday scan --html report.html`（浏览器报告）和 `nopeday ignore CVE-...`
（排除；始终会说明隐藏了多少）。

没有 root 权限也能运行，此时会列出无法查看的文件夹和其他用户的程序。在服务器上请用
`sudo "$(command -v nopeday)" scan` 查看全部内容。

## 检查内容

| 位置 | 对象 |
|---|---|
| 系统软件包 | Ubuntu、Debian、Alpine |
| 磁盘上的程序和项目 | npm、Python、PHP (Composer)、Java (jar、war)、Ruby |
| WordPress | 核心、插件和主题 |
| Python、Node.js、PHP 本身 | 包括用 nvm、uv、conda 安装的，并检查是否已停止支持 |
| 容器 | 正在运行的 Docker 或 Podman 容器的镜像（`--images` 检查全部） |
| 电脑 | 运行中的内核、是否需要重启、自动更新、系统支持期限 |

## 语言

输出跟随电脑的语言设置（在 WSL 中跟随 Windows 的语言）。也可以用 `--lang zh` 或 `NOPEDAY_LANG=zh` 指定。

## 隐私

安装了什么不会离开这台电脑。nopeday 下载对所有人都相同的公开清单，然后在本机比较。来源方只能看到下载了哪些清单，以及您用
`nopeday check` 查询的编号；如果您自己设置了 `GITHUB_TOKEN`，GitHub 还会知道是哪个账号。`--show-queries` 会列出每一个请求。

## 准确度与局限

测量结果、尚未测量的内容以及不支持的范围，请见[英文 README](../README.md#how-well-does-it-work)。WordPress 插件漏洞的公开清单从 2022 年开始，自述最后测试于更早版本 WordPress 的插件会单独列出名称。“未找到”不等于安全，只表示在检查过的
位置没有发现已知漏洞。

许可证：Apache-2.0
