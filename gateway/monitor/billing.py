"""精细化计费：按通道单价与实际 token 用量计算成本。"""


def calc_cost(channel, tokens_in: int, tokens_out: int) -> float:
    """成本 = 输入token/1000 * 输入单价 + 输出token/1000 * 输出单价（元）。"""
    cost = (
        tokens_in / 1000.0 * channel.cost_input
        + tokens_out / 1000.0 * channel.cost_output
    )
    return round(cost, 6)
