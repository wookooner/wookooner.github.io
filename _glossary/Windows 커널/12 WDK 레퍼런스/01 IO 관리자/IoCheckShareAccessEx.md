---
title: "IoCheckShareAccessEx"
ko: "공유 접근 확인(Ex)"
kind: function
summary: "IoCheckShareAccessEx 루틴은 파일 시스템 드라이버(FSD) 또는 기타 최상위 드라이버가 파일 객체에 대한 공유 접근이 허용되는지 확인하기 위해 호출한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocheckshareaccessex"
---

## 공식 설명

> The IoCheckShareAccessEx routine is called by file system drivers (FSDs) or other highest-level drivers to check whether shared access to a file object is permitted.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | Ntoskrnl.lib |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DesiredAccess` | in | Specifies an ACCESS_MASK value that indicates the desired type of access to the given file object. |  |
| `DesiredShareAccess` | in | Specifies the desired type of shared access to the file object for the current open request. |  |
| `FileObject` | in, out | A pointer to the file object for which to check access for the current open request. |  |
| `ShareAccess` | in, out | A pointer to the common share-access data structure that is associated with FileObject. |  |
| `Update` | in | Specifies whether to update the share-access status for FileObject. |  |
| `WritePermission` | in | Specifies whether the share access has write permission. |  |

## 반환값

The IoCheckShareAccessEx routine returns STATUS_SUCCESS if the requester's access to the file object is compatible with the way in which it is currently open.

## 출처

- Microsoft Learn: [IoCheckShareAccessEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocheckshareaccessex)
