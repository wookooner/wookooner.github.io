---
title: "ECP (Extra Create Parameters)"
ko: "추가 생성 매개변수"
kind: concept
aliases: ["Extra Create Parameters", "Extra Create Parameter", "ECP_LIST", "IoGetIrpExtraCreateParameter", "FsRtlFindExtraCreateParameter", "FltAllocateExtraCreateParameter"]
summary: "IRP_MJ_CREATE에 GUID로 구분되는 추가 데이터를 붙여 보내는 방식. 커널 쪽 요청자가 생성 요청의 맥락을 드라이버에 전달한다."
defined_in: "IoCreateFileEx/FltCreateFileEx2의 DriverContext (IO_DRIVER_CREATE_CONTEXT.ExtraCreateParameter) · ntifs.h / fltkernel.h"
related: ["[[IoCreateFile]]", "[[IRP]]", "[[Minifilter]]", "[[Reparse point]]"]
status: draft
---

## 어떻게 쓰이나

- 요청자가 `ECP_LIST`를 만들어 `IoCreateFileEx`/`FltCreateFileEx2`로 넘긴다. 받는 쪽은 `IoGetIrpExtraCreateParameter`로 목록을 얻고 GUID로 항목을 찾는다(`FsRtlFindExtraCreateParameter`).
- 사용자 모드 `NtCreateFile`에는 ECP를 넣는 인자가 없다.
- CVE-2018-0749 수정: SMBv2 서버가 특수 ECP를 붙여서 심볼릭 링크 외의 리파스 포인트를 걸러내게 했다. → [[Reparse point]]

## 확인 방법

- 문서: "Using Extra Create Parameters with an IRP_MJ_CREATE Operation" (IFS).
