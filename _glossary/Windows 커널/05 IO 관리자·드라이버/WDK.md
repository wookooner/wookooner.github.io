---
title: "WDK"
ko: "Windows 드라이버 개발 키트"
kind: tool
aliases: ["Windows Driver Kit", "wdm.h", "ntddk.h", "ntifs.h"]
summary: "Windows Driver Kit. 드라이버 개발용 헤더(wdm.h, ntddk.h, ntifs.h), 라이브러리, 빌드 도구, 문서 묶음."
related: ["[[WDM]]", "[[KMDF]]", "[[WinDbg]]"]
status: draft
---

## 어떻게 쓰이나

- Visual Studio와 함께 설치해 드라이버 프로젝트를 빌드한다.
- 헤더: `wdm.h`(기본), `ntddk.h`(+ 추가 커널 API), `ntifs.h`(파일 시스템·더 많은 내부 API), `fltKernel.h`([[Minifilter]]).
- 분석할 때 함수·구조체의 공식 정의를 찾는 1차 자료.

## 헷갈리는 점

- WDK 헤더에 없는 구조체([[EPROCESS|_EPROCESS]] 등)는 비공개다. 심볼(`dt nt!...`)로만 확인할 수 있다.
- WinDbg는 예전엔 WDK에 포함됐지만 지금은 별도 설치.
