# WhatsApp 26.46.74 — ObjC 类头文件导出

来源：已解密的 WhatsApp 26.46.74 IPA（/var/minis/shared/wa-dump/WhatsApp_26.46.74.ipa）。

- `WhatsApp/` — 主二进制 WhatsApp（22,664 个类；4,281 个 category 已并入对应类文件）
- `SharedModules/` — SharedModules.framework（9,919 个类；3,262 个 category）
- `CommonLibrary/` — CommonLibrary.framework（36 个类）
- `_index.tsv` — 每个目录一份：类名 / 父类 / 文件名
- `_categories_other.h` — 挂在系统类（如 NSError）或不存在的类上的 category

工具：/root/waapp/waclassdump.py（基于 /root/waapp/objcdump.py 的 Mach-O chained-fixup 解析）。
每个类一个 `.h`：`@interface 类名 : 父类 <协议>` + ivar 块 + @property + 实例/类方法（含由 type encoding 还原的参数类型）+ 追加的 category 块。

限制：Swift 类的 ivar 类型在二进制里没有类型串，输出为 id；C/C++ 结构体只给结构名。
