---
title: "MmGetSystemAddressForMdlSafe"
ko: "MDL의 시스템 주소 매핑"
kind: function
aliases: []
summary: "MDL이 설명하는 사용자 페이지를 커널 주소 공간에 매핑해 그 커널 주소를 돌려준다. Direct I/O 버퍼를 드라이버가 안전하게 읽고 쓰는 통로."
defined_in: "WDK 헤더 (wdm.h)"
related: ["[[MDL]]", "[[IRP.MdlAddress]]", "[[DO_DIRECT_IO]]", "[[Transfer type]]"]
status: draft
---

## 어떻게 쓰이나

- Direct I/O나 METHOD_IN/OUT_DIRECT 요청에서 `Irp->MdlAddress`를 넘겨 커널 가상 주소를 얻는다.
- 같은 물리 페이지를 커널 주소로도 보게 해 주는 것이라 별도 복사가 없다. 드라이버는 이 주소로 버퍼를 직접 읽거나 쓴다.
- 매핑에 실패하면 `NULL`을 돌려주므로 반드시 결과를 확인해야 한다. 이름 끝의 "Safe"가 그 차이다.

## 헷갈리는 점

- MDL 자체는 페이지 목록일 뿐이고, 이 함수를 불러야 실제로 접근 가능한 주소가 나온다.
- 반환값을 검사하지 않는 옛 매크로(`MmGetSystemAddressForMdl`)는 실패 시 버그체크로 이어진다.

## 확인 방법

- [공식 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmgetsystemaddressformdlsafe)에서 우선순위 인자와 반환 조건을 확인한다.

## 공식 레퍼런스 (Microsoft Learn)

> Learn more about: MmGetSystemAddressForMdlSafe

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 최소 지원 | Windows 2000 |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Mdl` | in | Pointer to a buffer whose corresponding base virtual address is to be mapped. |  |
| `Priority` | in | Specifies an MM_PAGE_PRIORITY value that indicates the importance of success under low available PTE conditions. |  |

### 반환값

MmGetSystemAddressForMdlSafe returns the base system-space virtual address that maps the physical pages that the specified MDL describes.

### 출처

- Microsoft Learn: [MmGetSystemAddressForMdlSafe](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmgetsystemaddressformdlsafe)
