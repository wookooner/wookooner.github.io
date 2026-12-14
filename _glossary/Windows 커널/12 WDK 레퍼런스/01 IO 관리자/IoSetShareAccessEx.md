---
title: "IoSetShareAccessEx"
ko: "공유 접근 권한 설정(Ex)"
kind: function
summary: "IoSetShareAccessEx 루틴은 지정한 파일 객체의 공유에 대한 접근 권한을 설정한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetshareaccessex"
---

## 공식 설명

> The IoSetShareAccessEx routine sets the access rights for sharing the specified file object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | Ntoskrnl.lib |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DesiredAccess` | in | Specifies an ACCESS_MASK value that represents the type of access requested for the file object. |  |
| `DesiredShareAccess` | in | Specifies the type of share access to be set for the file object. |  |
| `FileObject` | in, out | A pointer to the file object whose share access is being set or reset. |  |
| `ShareAccess` | out | A pointer to the SHARE_ACCESS structure that is associated with FileObject. |  |
| `WritePermission` | in, optional | A pointer to the value that specifies whether the file object has write permission. |  |

## 출처

- Microsoft Learn: [IoSetShareAccessEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetshareaccessex)
