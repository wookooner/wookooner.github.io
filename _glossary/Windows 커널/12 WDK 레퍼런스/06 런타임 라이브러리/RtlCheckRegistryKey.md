---
title: "RtlCheckRegistryKey"
ko: "레지스트리 키 존재 확인"
kind: function
summary: "RtlCheckRegistryKey 루틴은 지정한 이름의 키가 레지스트리에 존재하는지 확인한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcheckregistrykey"
---

## 공식 설명

> The RtlCheckRegistryKey routine checks for the existence of a given named key in the registry.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 2000 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RelativeTo` | in | Specifies whether Path is an absolute registry path or is relative to a predefined key path as one of the following. |  |
| `Path` | in | Specifies the registry path according to the RelativeTo value. |  |

## 반환값

If the given named key exists in the registry along the given relative path, RtlCheckRegistryKey returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [RtlCheckRegistryKey](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcheckregistrykey)
