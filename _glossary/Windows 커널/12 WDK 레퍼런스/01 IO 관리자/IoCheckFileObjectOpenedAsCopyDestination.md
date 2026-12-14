---
title: "IoCheckFileObjectOpenedAsCopyDestination"
ko: "복사 대상으로 열렸는지 확인"
kind: function
summary: "IoCheckFileObjectOpenedAsCopyDestination 함수에 대해 설명한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[IoCheckFileObjectOpenedAsCopySource]]", "[[NtCreateFile]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocheckfileobjectopenedascopydestination"
---

## 공식 설명

> Learn more about the IoCheckFileObjectOpenedAsCopyDestination function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 최소 지원 | Windows 11, version 22H2 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in | Pointer to the destination file object to check for copy intent. |  |

## 반환값

IoCheckFileObjectOpenedAsCopyDestination returns TRUE if the file object represents a destination file that was previously opened with copy file intent; otherwise it returns FALSE.

## 출처

- Microsoft Learn: [IoCheckFileObjectOpenedAsCopyDestination](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocheckfileobjectopenedascopydestination)
