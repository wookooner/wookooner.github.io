---
title: "ZwOpenKeyEx"
ko: "레지스트리 키 열기(확장)"
kind: function
summary: "ZwOpenKeyEx 루틴은 기존 레지스트리 키를 연다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopenkeyex"
---

## 공식 설명

> The ZwOpenKeyEx routine opens an existing registry key.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `KeyHandle` | out | A pointer to a HANDLE variable into which the routine writes the handle to the key. |  |
| `DesiredAccess` | in | Specifies the type of access to the key that the caller requests. |  |
| `ObjectAttributes` | in | A pointer to the object attributes of the key being opened. |  |
| `OpenOptions` | in | Specifies the options to apply when opening the key. |  |

## 반환값

ZwOpenKeyEx returns STATUS_SUCCESS if the call succeeds in opening the key.

## 출처

- Microsoft Learn: [ZwOpenKeyEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopenkeyex)
