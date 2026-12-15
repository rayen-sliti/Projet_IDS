##! TP1 NIDS - Notice Zeek : une IP source cumule plus de 15 connexions
##! infructueuses (etat S0 ou REJ) sur une fenetre glissante de 30 secondes.
@load base/frameworks/notice
@load base/frameworks/sumstats

module LabFailedConn;

export {
    redef enum Notice::Type += { Failed_Connection_Burst };
    ## Seuil : strictement plus de 15 echecs (le seuil SumStats est ">=" donc 15.5)
    const threshold: double = 15.5 &redef;
    const window: interval = 30secs &redef;
}

event zeek_init()
    {
    local r1 = SumStats::Reducer($stream="lab.failed_conn", $apply=set(SumStats::SUM));
    SumStats::create([$name="lab-failed-conn",
                      $epoch=window,
                      $reducers=set(r1),
                      $threshold=threshold,
                      $threshold_val(key: SumStats::Key, result: SumStats::Result) =
                          { return result["lab.failed_conn"]$sum; },
                      $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
                          {
                          NOTICE([$note=Failed_Connection_Burst,
                                  $src=key$host,
                                  $msg=fmt("%s a effectue %.0f connexions infructueuses (S0/REJ) en %s", key$host, result["lab.failed_conn"]$sum, window),
                                  $identifier=cat(key$host)]);
                          }]);
    }

event connection_state_remove(c: connection)
    {
    if ( c?$conn && c$conn?$conn_state && ( c$conn$conn_state == "S0" || c$conn$conn_state == "REJ" ) )
        SumStats::observe("lab.failed_conn", SumStats::Key($host=c$id$orig_h), SumStats::Observation($num=1));
    }
