---
title: "IO_RESOURCE_DESCRIPTOR.u.Memory"
ko: "메모리 주소 범위"
kind: field
summary: "다음 멤버를 사용하여 메모리 주소 범위를 지정한다. Windows Vista 이상용 드라이버는 이 멤버를 직접 갱신하지 않고 RtlIoDecodeMemIoResource와 RtlIoEncodeMemIoResource를 사용하여 읽고 갱신해야 한다."
defined_in: "IO_RESOURCE_DESCRIPTOR의 필드 (wdm.h)"
related: ["[[IO_RESOURCE_DESCRIPTOR]]", "[[RtlIoDecodeMemIoResource]]", "[[RtlIoEncodeMemIoResource]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_resource_descriptor"
---

## 공식 설명

> Specifies a range of memory addresses, using the following members: Drivers for Windows Vista and later versions of the Windows operating system must use RtlIoDecodeMemIoResource and RtlIoEncodeMemIoResource to read and update this member, rather than updating it directly.

- 소속: [[IO_RESOURCE_DESCRIPTOR]] (`wdm.h`)

## 출처

- Microsoft Learn: [IO_RESOURCE_DESCRIPTOR](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_resource_descriptor)
