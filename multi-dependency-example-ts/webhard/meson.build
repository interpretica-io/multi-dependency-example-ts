# Copyright (C) 2026 midair <midair@localhost>

tests = [
    'prologue',
    'epilogue',
    'web_gateway_oversized_line',
    'web_gateway_idle_connections',
    'web_hops_cap',
    'web_go_slow_body',
    'web_valid_request_control',
    'web_param_findings',
]

foreach test : tests
    test_exe = test
    test_c = test + '.c'
    package_tests_c += [ test_c ]
    executable(test_exe, test_c, install: true, install_dir: package_dir,
               dependencies: test_deps)
endforeach

install_data(['package.xml'], install_dir: package_dir)
