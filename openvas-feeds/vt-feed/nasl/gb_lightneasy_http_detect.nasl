# SPDX-FileCopyrightText: 2009 Greenbone AG
# Some text descriptions might be excerpted from (a) referenced
# source(s), and are Copyright (C) by the respective right holder(s).
#
# SPDX-License-Identifier: GPL-2.0-only

if(description)
{
  script_oid("1.3.6.1.4.1.25623.1.0.900371");
  script_version("2026-12-01T05:46:55+0000");
  script_tag(name:"last_modification", value:"2026-12-01 05:46:55 +0000 (Tue, 01 Dec 2026)");
  script_tag(name:"creation_date", value:"2009-06-19 09:45:44 +0200 (Fri, 19 Jun 2009)");
  script_tag(name:"cvss_base_vector", value:"AV:N/AC:L/Au:N/C:N/I:N/A:N");
  script_tag(name:"cvss_base", value:"0.0");
  script_name("LightNEasy Detection (HTTP)");
  script_category(ACT_GATHER_INFO);
  script_copyright("Copyright (C) 2009 Greenbone AG");
  script_family("Product detection");
  script_dependencies("find_service.nasl", "no404.nasl", "webmirror.nasl",
                      "DDI_Directory_Scanner.nasl", "gb_php_http_detect.nasl",
                      "global_settings.nasl");
  script_require_ports("Services/www", 80);
  script_exclude_keys("Settings/disable_cgi_scanning");

  script_tag(name:"summary", value:"HTTP based detection of LightNEasy.");

  script_tag(name:"qod_type", value:"remote_banner");

  exit(0);
}

include("http_func.inc");
include("http_keepalive.inc");
include("port_service_func.inc");
include("list_array_func.inc");
include("cpe.inc");
include("host_details.inc");

port = http_get_port( default:80 );

if( ! http_can_host_php( port:port ) )
  exit( 0 );

foreach dir( make_list_unique( "/lne", "/lightneasy", "/nodatabase", "/sqlite", "/", http_cgi_dirs( port:port ) ) ) {

  # nb: Some of the pattern below might be reflected on a Apache Server status page during e.g.
  # self scans (e.g. GET /LightNEasy.php?do=login matching "LightNEasy.php?do=login" >< rcvRes2).
  # The pattern below are partly historical and making them too strict could cause false negatives /
  # missing detections so just ignore this page here for now.
  if( dir == "/server-status" )
    continue;

  install = dir;
  if( dir == "/" ) dir = "";

  sndReq = http_get( item:dir + "/LightNEasy.php?do=login", port:port );
  rcvRes = http_keepalive_send_recv( port:port, data:sndReq );
  rcvRes2 = http_get_cache( item:dir + "/index.php", port:port );

  if( ( rcvRes =~ "^HTTP/1\.[01] 200" && ( "generator' content='LightNEasy" >< rcvRes || "LightNEasy.php?page=index" >< rcvRes || "css/lightneasy.css" >< rcvRes ) ) ||
      ( rcvRes2 =~ "^HTTP/1\.[01] 200" && ( "generator' content='LightNEasy" >< rcvRes2 || "LightNEasy.php?do=login" >< rcvRes2 || "css/lightneasy.css" >< rcvRes2 ) ) ) {

    version = "unknown";

    ver = eregmatch( pattern:"LightNEasy ([0-9.]+)", string:rcvRes );
    if( ! isnull( ver[1] ) ) {
      version = ver[1];
    } else {
      ver = eregmatch( pattern:"LightNEasy( Mini)? ([0-9.]+)", string:rcvRes2 );
      if( ! isnull( ver[2] ) ) version = ver[2];
    }

    set_kb_item( name:"lightneasy/detected", value:TRUE );
    set_kb_item( name:"lightneasy/http/detected", value:TRUE );

    if( "SQLite" >< rcvRes || "sqlite" >< rcvRes ) {

      set_kb_item( name:"lightneasy/sqlite/detected", value:TRUE );
      set_kb_item( name:"lightneasy/sqlite/" + port + "/detected", value:TRUE );

      cpe = "cpe:/a:sqlite:sqlite";

      register_product( cpe:cpe, location:install, port:port, service:"www" );

      log_message( data:build_detection_report( app:"SQLite",
                                                install:install,
                                                cpe:cpe ),
                   port:port );
    } else {
      set_kb_item( name:"lightneasy/nodb/detected", value:TRUE );
      set_kb_item( name:"lightneasy/nodb/" + port + "/detected", value:TRUE );
    }

    cpe = build_cpe( value:version, exp:"^([0-9.]+)", base:"cpe:/a:lightneasy:lightneasy:" );
    if( ! cpe )
      cpe = "cpe:/a:lightneasy:lightneasy";

    register_product( cpe:cpe, location:install, port:port, service:"www" );

    log_message( data:build_detection_report( app:"LightNEasy",
                                              version:version,
                                              install:install,
                                              cpe:cpe,
                                              concluded:ver[0] ),
                 port:port );
  }
}

exit( 0 );
