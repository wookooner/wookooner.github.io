---
title: "IoGetDeviceNumaNode"
ko: "장치 NUMA 노드 조회"
kind: function
summary: "IoGetDeviceNumaNode 루틴은 장치의 노드 번호를 가져온다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdevicenumanode"
---

## 공식 설명

> The IoGetDeviceNumaNode routine gets the node number of a device.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of the Windows operating systems. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Pdo` | in | A pointer to a physical device object (PDO). |  |
| `NodeNumber` | out | A pointer to a location into which the routine writes the node number, if the node number is known. |  |

## 반환값

IoGetDeviceNumaNode returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [IoGetDeviceNumaNode](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdevicenumanode)
