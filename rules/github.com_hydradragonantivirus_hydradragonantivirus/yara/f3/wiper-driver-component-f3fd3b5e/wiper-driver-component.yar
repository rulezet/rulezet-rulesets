rule wiper_driver_component {
    meta:
        description = "Wiper implant"
        filename = "usbdrv3.sys"

    strings:

                $switch_table1 = {4C89B424C8000000488B4F088B414883F802742D83F807742883F81F742383F824741E83F82D741983F831741483F836740F83F830740ABB240000C0E9}
                $switch_table2 = {488BF08B484883F903741D83F908741883F909741383F914740E83F920740983F9350F}

    condition:
        IsPeFile and $switch_table1 and $switch_table2
}