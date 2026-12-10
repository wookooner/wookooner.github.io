---
title: "확장 속성 (EA)"
ko: "Extended attributes"
kind: concept
aliases: ["Extended attributes", "Extended attribute", "EaBuffer", "FILE_FULL_EA_INFORMATION", "EA"]
summary: "파일에 붙는 이름-값 쌍 데이터. 파일을 열 때 EaBuffer로 넘기면 드라이버가 생성 인자처럼 해석하기도 한다."
defined_in: "NtCreateFile/IoCreateFile의 EaBuffer 인자 · FILE_FULL_EA_INFORMATION (WDK 헤더)"
related: ["[[CreateFile]]", "[[IoCreateFile]]", "[[SystemBuffer]]", "[[Named pipe]]", "[[Access mode mismatch]]"]
status: draft
---

## 어떻게 쓰이나

- 구조: `FILE_FULL_EA_INFORMATION` 목록 (`NextEntryOffset`, `Flags`, `EaNameLength`, `EaValueLength`, `EaName[]` 뒤에 값).
- `IRP_MJ_CREATE`에서는 `Irp->AssociatedIrp.SystemBuffer`로 전달된다. → [[SystemBuffer]]
- 파일 시스템이 아닌 드라이버도 "열 때 넘기는 설정값"으로 쓴다. 예: WS2IFSL(`NifsSct`/`NifsPvd`), [[Named pipe|NPFS]]의 `ClientProcessId`·`ClientSessionId`.

## 헷갈리는 점

- 드라이버가 EA 허용 여부를 `RequestorMode`로 정하면, KernelMode로 여는 경로(Initiator)를 통해 사용자가 임의 EA를 넣을 수 있다. → [[Access mode mismatch]]
- "EA"는 두 글자라 글 속 자동 밑줄 대상이 아니다.

## 확인 방법

- 디컴파일러로 드라이버 `IRP_MJ_CREATE` 핸들러가 SystemBuffer를 `FILE_FULL_EA_INFORMATION`으로 해석하는지(`EaName` 비교) 확인.
