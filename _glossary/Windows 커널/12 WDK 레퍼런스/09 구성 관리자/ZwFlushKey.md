---
title: "ZwFlushKey"
ko: "레지스트리 키 디스크 커밋"
kind: function
summary: "ZwFlushKey 루틴은 레지스트리 키를 디스크에 강제로 커밋한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
related: ["[[ZwCreateKey]]", "[[ZwOpenKey]]", "[[ZwSetValueKey]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwflushkey"
---

## 공식 설명

> The ZwFlushKey routine forces a registry key to be committed to disk.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `KeyHandle` | in | Handle to the registry key to be flushed to disk. | [[ZwCreateKey]], [[ZwOpenKey]] |

## 반환값

ZwFlushKey returns STATUS_SUCCESS if the key information was transferred to disk, or the appropriate error code on failure.

## 출처

- Microsoft Learn: [ZwFlushKey](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwflushkey)
